import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { cryptoki } from "@node-ctypes/cryptoki";

await describe("PKCS#11 URI parsing (RFC 7512)", async () => {
  const vectors = [
    ["pkcs11:", {}],
    ["pkcs11:object=my-pubkey;type=public", { object: "my-pubkey", type: "public" }],
    ["pkcs11:object=my-key;type=private?pin-source=file:/etc/token", { object: "my-key", type: "private", pinSource: "file:/etc/token" }],
    ["pkcs11:object=my-sign-key;type=private?module-name=mypkcs11", { object: "my-sign-key", type: "private", moduleName: "mypkcs11" }],
    ["pkcs11:object=my-sign-key;type=private?module-path=/mnt/libmypkcs11.so.1", { object: "my-sign-key", type: "private", modulePath: "/mnt/libmypkcs11.so.1" }],
    [
      "pkcs11:token=The%20Software%20PKCS%2311%20Softtoken;manufacturer=Snake%20Oil,%20Inc.;model=1.0;object=my-certificate;type=cert;id=%69%95%3E%5C%F4%BD%EC%91;serial=?pin-source=file:/etc/token_pin",
      { token: "The Software PKCS#11 Softtoken", manufacturer: "Snake Oil, Inc.", model: "1.0", object: "my-certificate", type: "cert", id: Buffer.from([0x69, 0x95, 0x3e, 0x5c, 0xf4, 0xbd, 0xec, 0x91]), serial: "", pinSource: "file:/etc/token_pin" },
    ],
    ["pkcs11:token=Software%20PKCS%2311%20softtoken;manufacturer=Snake%20Oil,%20Inc.?pin-value=the-pin", { token: "Software PKCS#11 softtoken", manufacturer: "Snake Oil, Inc.", pinValue: "the-pin" }],
    ["pkcs11:slot-description=Sun%20Metaslot", { slotDescription: "Sun Metaslot" }],
    ["pkcs11:library-manufacturer=Snake%20Oil,%20Inc.;library-description=Soft%20Token%20Library;library-version=1.23", { libraryManufacturer: "Snake Oil, Inc.", libraryDescription: "Soft Token Library", libraryVersion: { major: 1, minor: 23 } }],
    ["pkcs11:token=My%20token%25%20created%20by%20Joe;library-version=3;id=%01%02%03%Ba%dd%Ca%fe%04%05%06", { token: "My token% created by Joe", libraryVersion: { major: 3, minor: 0 }, id: Buffer.from([1, 2, 3, 0xba, 0xdd, 0xca, 0xfe, 4, 5, 6]) }],
    ["pkcs11:token=A%20name%20with%20a%20substring%20%25%3B;object=my-certificate;type=cert", { token: "A name with a substring %;", object: "my-certificate", type: "cert" }],
    ["pkcs11:token=Name%20with%20a%20small%20A%20with%20acute:%20%C3%A1;object=my-certificate;type=cert", { token: "Name with a small A with acute: á", object: "my-certificate", type: "cert" }],
  ] as const;

  for (const [input, expected] of vectors) {
    await it(`parses and round-trips ${input}`, () => {
      const uri = new cryptoki.URI(input);
      assert.deepEqual(uri.attributes, expected);
      const serialized = uri.toString();
      assert.deepEqual(new cryptoki.URI(serialized).attributes, expected);
      assert.equal(new cryptoki.URI(serialized).toString(), serialized);
      if (input === "pkcs11:") assert.equal(serialized, input);
    });
  }

  await it("keeps vendor path and query attributes in their original component", () => {
    const uri = new cryptoki.URI("pkcs11:token=my-token;object=my-certificate;type=cert;vendor-aaa=value-a?pin-source=file:/etc/token_pin&vendor-bbb=value-b");
    assert.equal(uri.attributes.vendor?.["vendor-aaa"], "value-a");
    assert.equal(uri.attributes.vendor?.["vendor-bbb"], "value-b");
    const roundTrip = new cryptoki.URI(uri.toString());
    assert.deepEqual(roundTrip.attributes, uri.attributes);
    assert.equal(new cryptoki.URI("pkcs11:object=x;vendor-aaa=1?vendor-bbb=2").toString(), "pkcs11:object=x;vendor-aaa=1?vendor-bbb=2");
  });

  await it("serializes binary IDs with uppercase hexadecimal and permits NUL bytes", () => {
    assert.equal(new cryptoki.URI("pkcs11:id=%ab%cd").toString(), "pkcs11:id=%AB%CD");
    assert.deepEqual(new cryptoki.URI("pkcs11:id=%00%01%02").attributes.id, Buffer.from([0, 1, 2]));
    // Non-strict query id is stored as a vendor Buffer; toString() must preserve raw non-UTF-8 bytes.
    assert.equal(new cryptoki.URI("pkcs11:?id=%ff%00%ab", false).toString(), "pkcs11:?id=%FF%00%AB");
  });

  const malformed = [
    ["https://example.com", /missing 'pkcs11:' scheme/],
    ["pkcs11:object=a;object=b", /duplicate path attribute 'object'/],
    ["pkcs11:?pin-source=file:/x&pin-value=1234", /both 'pin-source' and 'pin-value' present/],
    ["pkcs11:type=bogus", /invalid object 'type': bogus/],
    ["pkcs11:object=ab%2", /truncated percent-encoding/],
    ["pkcs11:object=ab%00cd", /embedded NUL byte/],
    ["pkcs11:object=a b", /invalid raw character/],
    ["pkcs11:object=a#b", /invalid raw character/],
    ["pkcs11:?module-name=first&module-name=second", /duplicate module attribute 'module-name'/],
    ["pkcs11:?module-path=/first&module-path=/second", /duplicate module attribute 'module-path'/],
    ["pkcs11:?token=test", /attribute 'token' in the wrong URI component/],
    ["pkcs11:module-name=test", /attribute 'module-name' in the wrong URI component/],
  ] as const;
  for (const [input, error] of malformed) {
    await it(`rejects ${input}`, () => assert.throws(() => new cryptoki.URI(input), error));
  }

  await it("accepts percent-encoded reserved characters", () => {
    assert.equal(new cryptoki.URI("pkcs11:object=a%20b%23c").attributes.object, "a b#c");
  });

  await it("validates malformed resolution options synchronously before loading a module", () => {
    const uri = new cryptoki.URI("pkcs11:");
    for (const readOnly of ["true", null]) {
      assert.throws(() => Reflect.apply(uri.resolve, uri, [{ readOnly }]), { name: "TypeError", message: "readOnly must be a boolean" });
    }
    assert.throws(() => Reflect.apply(uri.resolve, uri, [{ moduleSearchPaths: [1] }]), TypeError);
  });

  await it("treats undefined options as absent before validating the BigInt login policy", () => {
    const uri = new cryptoki.URI("pkcs11:");
    assert.throws(() => Reflect.apply(uri.resolve, uri, [{ pin: undefined, readOnly: undefined, login: 7n }]), {
      name: "TypeError",
      message: "login must be a LoginPolicy BigInt value (0n, 1n or 2n)",
    });
  });
});
