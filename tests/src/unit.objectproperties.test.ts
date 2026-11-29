import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { cryptoki, type PropertyValue } from "@node-ctypes/cryptoki";
import { ck } from "@node-ctypes/cryptoki/low-level";

function nested(value: PropertyValue) {
  assert.ok(Array.isArray(value), "a template is an attribute array");
  assert.ok(value.every((entry) => typeof entry === "object" && entry !== null && "type" in entry), "each nested entry is an attribute");
  return value.filter((entry) => typeof entry === "object" && entry !== null && "type" in entry);
}

await describe("ObjectProperties", async () => {
  await it("retains a typed class, label, boolean, binary value and DER object identifier", async () => {
    const value = Buffer.from([1, 2, 3, 4]);
    const objectId = Buffer.from([0x06, 0x02, 0x2a, 0x03]);
    const properties = new cryptoki.ObjectProperties([
      { type: ck.CKA_CLASS, value: ck.CKO_DATA },
      { type: ck.CKA_LABEL, value: "Test Labello" },
      { type: ck.CKA_TOKEN, value: true },
      { type: ck.CKA_VALUE, value },
      { type: ck.CKA_OBJECT_ID, value: objectId },
    ]);
    assert.equal(await properties.getCount(), 5);
    const values = new Map((await properties.getProperties()).map((property) => [property.type, property.value]));
    assert.equal(values.get(ck.CKA_CLASS), ck.CKO_DATA);
    assert.equal(values.get(ck.CKA_LABEL), "Test Labello");
    assert.equal(values.get(ck.CKA_TOKEN), true);
    assert.deepEqual(values.get(ck.CKA_VALUE), value);
    assert.deepEqual(values.get(ck.CKA_OBJECT_ID), objectId);
  });

  await it("starts with an empty template", async () => {
    const properties = new cryptoki.ObjectProperties();
    assert.equal(await properties.getCount(), 0);
    assert.deepEqual(await properties.getProperties(), []);
  });

  await it("round-trips nested typed templates", async () => {
    const properties = new cryptoki.ObjectProperties([{ type: ck.CKA_WRAP_TEMPLATE, value: [
      { type: ck.CKA_LABEL, value: "child" },
      { type: ck.CKA_TOKEN, value: true },
      { type: ck.CKA_DERIVE_TEMPLATE, value: [{ type: ck.CKA_VALUE, value: Buffer.from([1, 2, 3]) }] },
    ] }]);
    assert.equal(await properties.getCount(), 1);
    const [template] = await properties.getProperties();
    assert.equal(template.type, ck.CKA_WRAP_TEMPLATE);
    const children = nested(template.value);
    assert.equal(children[0].value, "child");
    assert.equal(children[1].value, true);
    assert.deepEqual(nested(children[2].value)[0].value, Buffer.from([1, 2, 3]));
  });

  await it("copies added templates and returns independent values", async () => {
    const child = new cryptoki.ObjectProperties([{ type: ck.CKA_LABEL, value: "original" }]);
    const parent = new cryptoki.ObjectProperties();
    parent.addTemplate(ck.CKA_WRAP_TEMPLATE, child);
    child.addString(ck.CKA_LABEL, "changed child");
    const children = nested((await parent.getProperties())[0].value);
    assert.equal(children[0].value, "original");
    children[0].value = "changed result";
    assert.equal(nested((await parent.getProperties())[0].value)[0].value, "original");
    assert.equal(await parent.getCount(), 1);
  });

  await it("rejects values outside CK_ULONG instead of wrapping or truncating", async () => {
    const properties = new cryptoki.ObjectProperties();
    for (const value of [-1n, 1n << 64n]) {
      assert.throws(() => properties.addNumeric(ck.CKA_VALUE_LEN, value), RangeError, String(value));
      assert.throws(() => new cryptoki.ObjectProperties([{ type: ck.CKA_VALUE_LEN, value }]), RangeError);
    }
    for (const value of [-1, 1.5, Number.NaN, Number.POSITIVE_INFINITY, 2 ** 53, 32]) {
      assert.throws(() => Reflect.apply(properties.addNumeric, properties, [ck.CKA_VALUE_LEN, value]), TypeError, String(value));
      assert.throws(() => Reflect.construct(cryptoki.ObjectProperties, [[{ type: ck.CKA_VALUE_LEN, value }]]), TypeError);
    }
    assert.equal(await properties.getCount(), 0, "rejected values are not added");
    properties.addNumeric(ck.CKA_VALUE_LEN, 32n);
    assert.equal((await properties.getProperties())[0].value, 32n);
  });
});
