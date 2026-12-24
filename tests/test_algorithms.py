import json
import tempfile
import time
import unittest
from pathlib import Path

from quantumshield.algorithms import algorithm_name, algorithms_in_path, algorithms_in_text, describe
from quantumshield.cbom import cbom_dict
from quantumshield.inventory import inventory_path
from quantumshield.scanner import scan_path


def names(text, file="a.py"):
    return {(u.name, u.line) for u in algorithms_in_text(text, file)}


def cbom_for(files):
    with tempfile.TemporaryDirectory() as tmp:
        for name, text in files.items():
            path = Path(tmp, name)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
        bom = cbom_dict(scan_path(tmp), inventory=inventory_path(tmp), algorithms=algorithms_in_path(tmp))
    return {c["name"]: c for c in bom["components"]}


def props(component):
    return {p["name"]: p["value"] for p in component["properties"]}


class NameTests(unittest.TestCase):
    def test_whole_tokens(self):
        for token, want in {
            "sha256": "SHA-256", "SHA-1": "SHA-1", "sha3_512": "SHA3-512", "aes-256-gcm": "AES-256-GCM",
            "AES/GCM/NoPadding": "AES-GCM", "DES/ECB/PKCS5Padding": "DES-ECB", "DESede/CBC/PKCS5Padding": "3DES",
            "HmacSHA256": "HMAC-SHA256", "PBKDF2WithHmacSHA512": "PBKDF2-HMAC-SHA512", "RS256": "RS256",
            "SHA256withECDSA": "SHA256withECDSA", "TLSv1.3": "TLSv1.3", "TLSv1": "TLSv1.0", "ML-KEM-768": "ML-KEM-768",
            "SLH-DSA-SHA2-128s": "SLH-DSA-SHA2-128s", "X25519MLKEM768": "X25519MLKEM768",
            "chacha20-poly1305@openssh.com": "ChaCha20-Poly1305", "prime256v1": "P-256",
        }.items():
            self.assertEqual(algorithm_name(token), want, token)

    def test_ambiguous_or_partial_tokens_are_not_names(self):
        for token in ("DES", "RSA", "EC", "bcrypt", "RSA-2048-display-only", "sha256sum", "aes", "tls", "AES-GCMX", ""):
            self.assertEqual(algorithm_name(token), "", token)


class CallTests(unittest.TestCase):
    def test_python(self):
        text = ("a = hashlib.sha512(x)\n"
                "b = hmac.new(k, msg, hashlib.sha256).digest()\n"
                "c = hashlib.pbkdf2_hmac('sha256', p, s, 1)\n"
                "d = rsa.generate_private_key(\n    public_exponent=65537,\n    key_size=3072,\n)\n"
                "e = AES.new(key, AES.MODE_GCM)\n")
        self.assertEqual(names(text), {("SHA-512", 1), ("HMAC-SHA256", 2), ("PBKDF2-HMAC-SHA256", 3),
                                       ("RSA-3072", 4), ("AES-GCM", 8)})

    def test_key_size_is_left_out_when_not_shown(self):
        self.assertEqual(names("k = rsa.generate_private_key(public_exponent=65537, key_size=bits)\n"), {("RSA", 1)})
        self.assertEqual(names('Cipher.getInstance("AES/GCM/NoPadding");\n', "A.java"), {("AES-GCM", 1)})

    def test_other_languages(self):
        self.assertEqual(names("crypto.createCipheriv('aes-256-gcm', k, iv)\n"
                               "crypto.generateKeyPairSync('rsa', { modulusLength: 2048 })\n", "a.js"),
                         {("AES-256-GCM", 1), ("RSA-2048", 2)})
        self.assertEqual(names("b, _ := aes.NewCipher(k)\ng, _ := cipher.NewGCM(b)\nmlkem.GenerateKey768()\n", "a.go"),
                         {("AES-GCM", 2), ("ML-KEM-768", 3)})
        self.assertEqual(names("EVP_aes_128_cbc();\nEVP_des_ede3_cbc();\n", "a.c"), {("AES-128-CBC", 1), ("3DES", 2)})
        self.assertEqual(names("use sha2::Sha256;\nlet h = Sha256::digest(d);\n", "a.rs"), {("SHA-256", 2)})
        self.assertEqual(names('g = KeyPairGenerator.getInstance("RSA");\ng.initialize(4096);\n', "A.java"), {("RSA-4096", 1)})

    def test_constant_is_resolved_across_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "settings.py").write_text('LEGACY = "sha1"\n')
            Path(tmp, "use.py").write_text("import hashlib\nh = hashlib.new(LEGACY, data)\n")
            got = {(u.name, u.file, u.line, u.evidence) for u in algorithms_in_path(tmp)}
        self.assertIn(("SHA-1", "use.py", 2, "constant"), got)

    def test_constant_with_two_values_is_not_resolved(self):
        self.assertEqual({u for u in algorithms_in_text('ALG = "sha1"\nALG = pick("x")\nALG = "other"\nhashlib.new(ALG)\n', "a.py")
                          if u.evidence == "constant"}, set())


class MentionTests(unittest.TestCase):
    def test_mentions_are_not_uses(self):
        for line in ("# hashlib.md5(x)", "err = 'must be a hex sha256'", "warn(\"change 'sha1' to 'sha256' soon\")",
                     "row = {'sha256': digest}", 'digest = data.get("sha256")', 'h := u.Get("sha1")', "Docs: ``hashlib.sha1`` is lazy",
                     'const bcrypt = require("bcrypt")', "USE_RC4 = False"):
            self.assertEqual(names(line + "\n"), set(), line)

    def test_configuration_values(self):
        self.assertEqual(names("cipher: AES-256-GCM\n", "a.yml"), {("AES-256-GCM", 1)})
        self.assertEqual(names('{"sha256": "abc", "jwt": "x"}\n', "a.json"), set())
        self.assertEqual(names("name: aes-gcm\n", "ci.yml"), set())
        self.assertEqual(names("note: we moved from SHA-1 to SHA-256 in the spring\n", "a.yml"), set())
        self.assertEqual(names("ssl_protocols TLSv1.2 TLSv1.3;\n", "nginx.conf"), {("TLSv1.2", 1), ("TLSv1.3", 1)})

    def test_long_lines_stay_fast(self):
        start = time.time()
        for text in ("hmac.new(" * 20000, "hashlib.md5(x);" * 20000, "pbkdf2Sync(" * 20000 + "'sha", "sha x=\"" * 40000):
            algorithms_in_text(text, "a.py")
            algorithms_in_text(text, "a.yml")
        self.assertLess(time.time() - start, 20)


class PemTests(unittest.TestCase):
    # Public key only, made for this test.
    EC = ("-----BEGIN PUBLIC KEY-----\n"
          "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEKG8rC/fEZBafsiNYzYYl7ZAonfy97m8dWmjb0hnSZBa8MXPA8D66k2KM5/m/B56wUNWWbJd3hCplZNW7Hlpqog=="
          "\n-----END PUBLIC KEY-----\n")
    RSA = ("-----BEGIN PUBLIC KEY-----\n"
          "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAlpKjYVIwp3IpFYJMeYZiB0kAGCoOmGydeN3YQ6ZVfJl5ybtsddVC1J96Hl0tU5vF8CppmjT7J5Piy4AbMoH2tQtiHe/BUft4MLcWl6ZnGDXYERus47kXez22YJbT28LAUGg3UqDMHopuFzkkn7PLKkdzKdUmFpfdjfIc2uweSYwWfVQBlKIRwfffFudtY5Tx+ADbANfITZnHVVjnpwc+RAj4K+KDbuSSqA6Z0coKshl7AA0YkpPB5oPFfIyCSUjrdCy3OZSCZkJ/z3Is5Gq1q5h0q/s4iBdTEIJ1w7dYQjnH0D/ONVRw+63P2o5iQz7jQL79AWf6A5fCTKL20GunlwIDAQAB"
          "\n-----END PUBLIC KEY-----\n")

    def test_size_and_curve(self):
        self.assertEqual(names(self.EC, "k.pem"), {("ECDSA-P256", 1)})
        self.assertEqual(names("\n" + self.RSA, "k.pem"), {("RSA-2048", 2)})

    def test_damaged_pem_is_ignored(self):
        body = self.RSA.splitlines()
        for cut in range(1, len(body[1]), 7):
            names("\n".join([body[0], body[1][:cut], body[-1]]), "k.pem")
        self.assertEqual(names("\n".join([body[0], body[1][:40], body[-1]]), "k.pem"), set())


class CbomTests(unittest.TestCase):
    def test_finding_moves_to_the_exact_name(self):
        c = cbom_for({"a.py": "h = hashlib.md5(x)\n"})
        self.assertEqual(set(c), {"MD5"})
        self.assertEqual(props(c["MD5"])["quantumshield:rule-ids"], "QS008")
        self.assertEqual(props(c["MD5"])["quantumshield:severity"], "medium")
        self.assertEqual(c["MD5"]["evidence"]["occurrences"], [{"location": "a.py", "line": 1}])

    def test_unknown_details_keep_the_family_component(self):
        c = cbom_for({"a.py": "h = hashlib.md5(x)\n", "b.rb": "Digest::MD5.hexdigest(x)\n"})
        self.assertIn("MD5 or SHA-1", c)
        self.assertEqual(c["MD5 or SHA-1"]["evidence"]["occurrences"], [{"location": "b.rb", "line": 1}])

    def test_no_occurrence_is_lost(self):
        files = {"a.py": "h = hashlib.sha1(x)\ns = 'RSA-2048'\nk = ec.generate_private_key(ec.SECP384R1())\n",
                 "t.yml": "min: TLSv1.0\nalg: RS256\n"}
        with tempfile.TemporaryDirectory() as tmp:
            for n, t in files.items():
                Path(tmp, n).write_text(t)
            result = scan_path(tmp)
            plain = cbom_dict(result, inventory=inventory_path(tmp))
            exact = cbom_dict(result, inventory=inventory_path(tmp), algorithms=algorithms_in_path(tmp))

        def places(bom):
            return {(o["location"], o["line"]) for c in bom["components"] for o in c["evidence"]["occurrences"]}
        self.assertLessEqual(places(plain), places(exact))
        rules = {r for c in exact["components"] for r in props(c).get("quantumshield:rule-ids", "").split(",") if r}
        self.assertEqual(rules, {f.rule_id for f in result.findings})

    def test_levels(self):
        self.assertEqual(describe("AES-256-GCM")["nist_level"], 5)
        self.assertEqual(describe("ML-KEM-768")["nist_level"], 3)
        self.assertEqual(describe("ML-DSA-44")["nist_level"], 2)
        self.assertIsNone(describe("AES-GCM")["nist_level"])
        self.assertTrue(describe("ECDSA-P256")["quantum_vulnerable"])
        self.assertFalse(describe("X25519MLKEM768")["quantum_vulnerable"])

    def test_maven_and_cmake_libraries(self):
        c = cbom_for({"pom.xml": "<artifactId>bcprov-jdk18on</artifactId>\n", "CMakeLists.txt": "find_package(OpenSSL REQUIRED)\n"})
        self.assertIn("bcprov-jdk18on", c)
        self.assertIn("OpenSSL", c)


if __name__ == "__main__":
    unittest.main()
