from __future__ import annotations

import json
import random
from dataclasses import dataclass
from itertools import product
from pathlib import Path
from typing import Callable

from .prompting import build_user_prompt


@dataclass(frozen=True)
class Example:
    example_id: str
    family: str
    prompt: str
    completion: str
    expected_cwes: list[str]
    expected_severities: list[str]
    expected_pqc_status: str
    expected_weak_crypto: list[str]

    def to_record(self) -> dict:
        return {
            "id": self.example_id,
            "family": self.family,
            "prompt": self.prompt,
            "completion": self.completion,
            "expected_cwes": self.expected_cwes,
            "expected_severities": self.expected_severities,
            "expected_pqc_status": self.expected_pqc_status,
            "expected_weak_crypto": self.expected_weak_crypto,
        }


def _json_completion(payload: dict) -> str:
    return json.dumps(payload, indent=2, ensure_ascii=True)


def _review(
    *,
    summary: str,
    vulnerabilities: list[dict],
    strategy: str,
    fixed_code: str,
    pqc_status: str,
    pqc_findings: list[str],
    pqc_guidance: list[str],
    references: list[str],
) -> str:
    return _json_completion(
        {
            "summary": summary,
            "vulnerabilities": vulnerabilities,
            "secure_remediation": {
                "strategy": strategy,
                "fixed_code": fixed_code,
            },
            "pqc_readiness": {
                "status": pqc_status,
                "findings": pqc_findings,
            },
            "pqc_migration_guidance": pqc_guidance,
            "references": references,
        }
    )


def _finding(
    title: str,
    cwe: str,
    severity: str,
    explanation: str,
    evidence: list[str],
    weak_crypto: list[str] | None = None,
) -> dict:
    return {
        "title": title,
        "cwe": cwe,
        "severity": severity,
        "explanation": explanation,
        "evidence": evidence,
        "weak_crypto": weak_crypto or [],
    }


def _base_refs() -> list[str]:
    return [
        "OWASP Top 10",
        "MITRE CWE",
        "Oracle Java Security Guide",
    ]


def _pqc_refs() -> list[str]:
    return [
        "NIST FIPS 203 ML-KEM",
        "NIST FIPS 204 ML-DSA",
        "NIST FIPS 205 SLH-DSA",
        "NIST PQC Migration Guidance",
    ]


def generate_sql_injection_examples() -> list[Example]:
    classes = ["UserLookupServlet", "AccountSearchController", "CustomerDao", "InvoiceQueryResource", "TenantMemberRepository"]
    tables = ["users", "accounts", "customers", "invoices"]
    params = ["username", "email", "accountId", "invoiceId", "tenant"]
    methods = ["doGet", "search", "findByField", "load"]
    examples: list[Example] = []

    for index, (clazz, table, param, method) in enumerate(product(classes, tables, params, methods), start=1):
        java_code = f"""import java.sql.*;
import javax.servlet.http.*;

public class {clazz} extends HttpServlet {{
    public String {method}(HttpServletRequest request, Connection connection) throws Exception {{
        String value = request.getParameter("{param}");
        Statement stmt = connection.createStatement();
        ResultSet rs = stmt.executeQuery("SELECT * FROM {table} WHERE {param} = '" + value + "'");
        return rs.next() ? rs.getString(1) : "not-found";
    }}
}}"""
        fixed_code = f"""import java.sql.*;
import javax.servlet.http.*;

public class {clazz} extends HttpServlet {{
    public String {method}(HttpServletRequest request, Connection connection) throws Exception {{
        String value = request.getParameter("{param}");
        String sql = "SELECT * FROM {table} WHERE {param} = ?";
        try (PreparedStatement stmt = connection.prepareStatement(sql)) {{
            stmt.setString(1, value);
            try (ResultSet rs = stmt.executeQuery()) {{
                return rs.next() ? rs.getString(1) : "not-found";
            }}
        }}
    }}
}}"""
        completion = _review(
            summary=f"SQL injection is present in {clazz}.{method} because untrusted request data is concatenated into a SQL query.",
            vulnerabilities=[
                _finding(
                    "SQL injection",
                    "CWE-89",
                    "High",
                    "User-controlled input is concatenated into a SQL statement and executed without parameter binding, allowing query manipulation.",
                    [
                        f'String value = request.getParameter("{param}");',
                        f'ResultSet rs = stmt.executeQuery("SELECT * FROM {table} WHERE {param} = \'" + value + "\'");',
                    ],
                )
            ],
            strategy="Replace Statement with PreparedStatement and bind user input through parameters.",
            fixed_code=fixed_code,
            pqc_status="Not impacted",
            pqc_findings=["The code path does not use public-key cryptography, so there is no direct PQC migration concern in this snippet."],
            pqc_guidance=["Keep cryptography decisions isolated from data-access code so future crypto changes remain localized."],
            references=_base_refs() + ["OWASP Injection Prevention Cheat Sheet"],
        )
        examples.append(
            Example(
                example_id=f"sqli-{index:04d}",
                family="sql_injection",
                prompt=build_user_prompt(java_code),
                completion=completion,
                expected_cwes=["CWE-89"],
                expected_severities=["High"],
                expected_pqc_status="Not impacted",
                expected_weak_crypto=[],
            )
        )
    return examples


def generate_command_injection_examples() -> list[Example]:
    classes = ["BackupController", "LogExportService", "ArchiveJob", "MediaTool", "SupportBundleService"]
    params = ["target", "filename", "archive", "host"]
    commands = ["tar -czf", "zip -r", "grep", "ping -c 1"]
    methods = ["run", "handle", "execute", "download"]
    examples: list[Example] = []

    for index, (clazz, param, command, method) in enumerate(product(classes, params, commands, methods), start=1):
        java_code = f"""import javax.servlet.http.*;

public class {clazz} {{
    public void {method}(HttpServletRequest request) throws Exception {{
        String value = request.getParameter("{param}");
        Runtime.getRuntime().exec("{command} " + value);
    }}
}}"""
        fixed_code = f"""import java.util.Set;
import javax.servlet.http.*;

public class {clazz} {{
    private static final Set<String> ALLOWED = Set.of("daily", "weekly", "monthly");

    public void {method}(HttpServletRequest request) throws Exception {{
        String value = request.getParameter("{param}");
        if (!ALLOWED.contains(value)) {{
            throw new IllegalArgumentException("Unsupported value");
        }}
        new ProcessBuilder("{command.split()[0]}", value).start();
    }}
}}"""
        completion = _review(
            summary=f"Command injection is present in {clazz}.{method} because request input is appended to an operating-system command.",
            vulnerabilities=[
                _finding(
                    "OS command injection",
                    "CWE-78",
                    "High",
                    "Untrusted request data flows into Runtime.exec, enabling attackers to alter the executed command.",
                    [
                        f'String value = request.getParameter("{param}");',
                        f'Runtime.getRuntime().exec("{command} " + value);',
                    ],
                )
            ],
            strategy="Avoid shell command composition. Enforce an allowlist and pass arguments as separate tokens.",
            fixed_code=fixed_code,
            pqc_status="Not impacted",
            pqc_findings=["No public-key cryptography is used in this code path."],
            pqc_guidance=["Keep system command execution separated from crypto and identity workflows for easier future hardening."],
            references=_base_refs() + ["OWASP OS Command Injection Defense Cheat Sheet"],
        )
        examples.append(
            Example(
                example_id=f"cmdi-{index:04d}",
                family="command_injection",
                prompt=build_user_prompt(java_code),
                completion=completion,
                expected_cwes=["CWE-78"],
                expected_severities=["High"],
                expected_pqc_status="Not impacted",
                expected_weak_crypto=[],
            )
        )
    return examples


def generate_path_traversal_examples() -> list[Example]:
    classes = ["DownloadController", "TemplateLoader", "ReportReader", "AttachmentService", "ExportArchiveReader"]
    roots = ["/srv/files", "/opt/app/templates", "/data/reports", "/var/app/uploads"]
    params = ["file", "name", "path", "document"]
    methods = ["download", "open", "read", "fetch"]
    examples: list[Example] = []

    for index, (clazz, root, param, method) in enumerate(product(classes, roots, params, methods), start=1):
        java_code = f"""import java.nio.file.*;
import javax.servlet.http.*;

public class {clazz} {{
    public byte[] {method}(HttpServletRequest request) throws Exception {{
        Path baseDir = Paths.get("{root}");
        Path requested = baseDir.resolve(request.getParameter("{param}"));
        return Files.readAllBytes(requested);
    }}
}}"""
        fixed_code = f"""import java.nio.file.*;
import javax.servlet.http.*;

public class {clazz} {{
    public byte[] {method}(HttpServletRequest request) throws Exception {{
        Path baseDir = Paths.get("{root}").toAbsolutePath().normalize();
        Path requested = baseDir.resolve(request.getParameter("{param}")).normalize();
        if (!requested.startsWith(baseDir)) {{
            throw new SecurityException("Path traversal attempt detected");
        }}
        return Files.readAllBytes(requested);
    }}
}}"""
        completion = _review(
            summary=f"Path traversal is present in {clazz}.{method} because the requested file path is resolved without boundary validation.",
            vulnerabilities=[
                _finding(
                    "Path traversal",
                    "CWE-22",
                    "High",
                    "User-controlled path fragments are resolved directly against a filesystem root without canonical boundary checks.",
                    [
                        f'Path baseDir = Paths.get("{root}");',
                        f'Path requested = baseDir.resolve(request.getParameter("{param}"));',
                    ],
                )
            ],
            strategy="Normalize the resolved path and reject any value that escapes the intended base directory.",
            fixed_code=fixed_code,
            pqc_status="Not impacted",
            pqc_findings=["The snippet does not include public-key cryptography or certificate handling."],
            pqc_guidance=["No direct PQC change is required for this file access logic."],
            references=_base_refs() + ["OWASP Path Traversal"],
        )
        examples.append(
            Example(
                example_id=f"path-{index:04d}",
                family="path_traversal",
                prompt=build_user_prompt(java_code),
                completion=completion,
                expected_cwes=["CWE-22"],
                expected_severities=["High"],
                expected_pqc_status="Not impacted",
                expected_weak_crypto=[],
            )
        )
    return examples


def generate_xxe_examples() -> list[Example]:
    classes = ["XmlInvoiceParser", "SoapMessageReader", "ProfileImporter", "PartnerFeedLoader"]
    methods = ["parse", "load", "read"]
    inputs = ["xml", "payload", "body", "document"]
    examples: list[Example] = []

    for index, (clazz, method, value_name) in enumerate(product(classes, methods, inputs), start=1):
        java_code = f"""import java.io.*;
import javax.xml.parsers.*;
import org.w3c.dom.Document;

public class {clazz} {{
    public Document {method}(String {value_name}) throws Exception {{
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        DocumentBuilder builder = factory.newDocumentBuilder();
        return builder.parse(new ByteArrayInputStream({value_name}.getBytes()));
    }}
}}"""
        fixed_code = f"""import java.io.*;
import javax.xml.XMLConstants;
import javax.xml.parsers.*;
import org.w3c.dom.Document;

public class {clazz} {{
    public Document {method}(String {value_name}) throws Exception {{
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        factory.setFeature("http://xml.org/sax/features/external-general-entities", false);
        factory.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
        factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "");
        factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_SCHEMA, "");
        factory.setXIncludeAware(false);
        factory.setExpandEntityReferences(false);
        DocumentBuilder builder = factory.newDocumentBuilder();
        return builder.parse(new ByteArrayInputStream({value_name}.getBytes()));
    }}
}}"""
        completion = _review(
            summary=f"XXE risk is present in {clazz}.{method} because the XML parser is created with insecure defaults.",
            vulnerabilities=[
                _finding(
                    "XML external entity processing",
                    "CWE-611",
                    "High",
                    "The parser accepts XML input without disabling external entities and DTD processing, allowing XXE-style attacks.",
                    [
                        "DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();",
                        "DocumentBuilder builder = factory.newDocumentBuilder();",
                    ],
                )
            ],
            strategy="Disable DTD and external entity resolution before parsing untrusted XML.",
            fixed_code=fixed_code,
            pqc_status="Not impacted",
            pqc_findings=["No public-key cryptography is present in this parser implementation."],
            pqc_guidance=["No direct PQC migration work is required for this XML parser code."],
            references=_base_refs() + ["OWASP XXE Prevention Cheat Sheet"],
        )
        examples.append(
            Example(
                example_id=f"xxe-{index:04d}",
                family="xxe",
                prompt=build_user_prompt(java_code),
                completion=completion,
                expected_cwes=["CWE-611"],
                expected_severities=["High"],
                expected_pqc_status="Not impacted",
                expected_weak_crypto=[],
            )
        )
    return examples


def generate_deserialization_examples() -> list[Example]:
    classes = ["SessionRestoreService", "MessageImporter", "CacheBootstrapper"]
    fields = ["blob", "payload", "bytes"]
    methods = ["restore", "read", "load"]
    examples: list[Example] = []

    for index, (clazz, field_name, method) in enumerate(product(classes, fields, methods), start=1):
        java_code = f"""import java.io.*;

public class {clazz} {{
    public Object {method}(byte[] {field_name}) throws Exception {{
        ObjectInputStream in = new ObjectInputStream(new ByteArrayInputStream({field_name}));
        return in.readObject();
    }}
}}"""
        fixed_code = f"""import java.io.*;
import java.util.Map;
import com.fasterxml.jackson.databind.ObjectMapper;

public class {clazz} {{
    private final ObjectMapper mapper = new ObjectMapper();

    public Map<String, Object> {method}(byte[] {field_name}) throws Exception {{
        return mapper.readValue({field_name}, Map.class);
    }}
}}"""
        completion = _review(
            summary=f"Insecure deserialization is present in {clazz}.{method} because untrusted bytes are passed to ObjectInputStream.readObject().",
            vulnerabilities=[
                _finding(
                    "Insecure deserialization",
                    "CWE-502",
                    "High",
                    "Native Java deserialization of untrusted data can trigger gadget chains and unsafe object construction.",
                    [
                        f"ObjectInputStream in = new ObjectInputStream(new ByteArrayInputStream({field_name}));",
                        "return in.readObject();",
                    ],
                )
            ],
            strategy="Do not deserialize untrusted Java objects. Use a constrained data format such as JSON with explicit DTOs.",
            fixed_code=fixed_code,
            pqc_status="Not impacted",
            pqc_findings=["The issue is application deserialization, not cryptographic design."],
            pqc_guidance=["No direct PQC migration step is required for this class."],
            references=_base_refs() + ["OWASP Deserialization Cheat Sheet"],
        )
        examples.append(
            Example(
                example_id=f"deser-{index:04d}",
                family="insecure_deserialization",
                prompt=build_user_prompt(java_code),
                completion=completion,
                expected_cwes=["CWE-502"],
                expected_severities=["High"],
                expected_pqc_status="Not impacted",
                expected_weak_crypto=[],
            )
        )
    return examples


def generate_hardcoded_secret_examples() -> list[Example]:
    classes = ["JwtSigner", "DbConfig", "WebhookVerifier", "ApiClientFactory"]
    variable_names = ["secret", "apiKey", "password", "token"]
    literal_values = ["super-secret-demo-key", "dbPassword123!", "hardcoded-hmac-value", "partner-token-fixed"]
    examples: list[Example] = []

    for index, (clazz, name, literal) in enumerate(product(classes, variable_names, literal_values), start=1):
        java_code = f"""public class {clazz} {{
    private static final String {name.upper()} = "{literal}";

    public String currentSecret() {{
        return {name.upper()};
    }}
}}"""
        fixed_code = f"""public class {clazz} {{
    private final String secret;

    public {clazz}() {{
        this.secret = System.getenv("{name.upper()}");
        if (this.secret == null || this.secret.isBlank()) {{
            throw new IllegalStateException("Missing secret configuration");
        }}
    }}

    public String currentSecret() {{
        return secret;
    }}
}}"""
        completion = _review(
            summary=f"A hardcoded secret is embedded in {clazz}, which creates credential exposure and rotation risk.",
            vulnerabilities=[
                _finding(
                    "Hardcoded secret",
                    "CWE-798",
                    "High",
                    "A credential or cryptographic secret is compiled into the code, making extraction and uncontrolled reuse likely.",
                    [f'private static final String {name.upper()} = "{literal}";'],
                    ["hardcoded secret"],
                )
            ],
            strategy="Load secrets from a dedicated secret source such as environment variables or a vault and fail closed when the value is absent.",
            fixed_code=fixed_code,
            pqc_status="Monitor",
            pqc_findings=["Secret externalization improves crypto agility and key rotation, which also helps future PQC transitions."],
            pqc_guidance=["Move all key and secret material behind configuration boundaries so algorithm swaps do not require code changes."],
            references=_base_refs() + ["OWASP Secrets Management Cheat Sheet"],
        )
        examples.append(
            Example(
                example_id=f"secret-{index:04d}",
                family="hardcoded_secret",
                prompt=build_user_prompt(java_code),
                completion=completion,
                expected_cwes=["CWE-798"],
                expected_severities=["High"],
                expected_pqc_status="Monitor",
                expected_weak_crypto=["hardcoded secret"],
            )
        )
    return examples


def generate_weak_random_examples() -> list[Example]:
    classes = ["ResetTokenService", "InviteCodeGenerator", "SessionIdFactory", "OtpBuilder"]
    methods = ["createToken", "issue", "generate", "nextCode"]
    sources = ["new Random()", "Math.random()"]
    examples: list[Example] = []

    for index, (clazz, method, source) in enumerate(product(classes, methods, sources), start=1):
        if source == "new Random()":
            generation = "Random random = new Random();\n        return Long.toHexString(random.nextLong());"
            evidence = ["Random random = new Random();", "return Long.toHexString(random.nextLong());"]
        else:
            generation = 'return String.valueOf((long) (Math.random() * 1_000_000_000L));'
            evidence = ['return String.valueOf((long) (Math.random() * 1_000_000_000L));']

        java_code = f"""import java.util.Random;

public class {clazz} {{
    public String {method}() {{
        {generation}
    }}
}}"""
        fixed_code = f"""import java.security.SecureRandom;
import java.util.HexFormat;

public class {clazz} {{
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    public String {method}() {{
        byte[] bytes = new byte[16];
        SECURE_RANDOM.nextBytes(bytes);
        return HexFormat.of().formatHex(bytes);
    }}
}}"""
        completion = _review(
            summary=f"Weak randomness is used in {clazz}.{method}, making generated tokens predictable.",
            vulnerabilities=[
                _finding(
                    "Insufficiently random values",
                    "CWE-330",
                    "High",
                    "Security-sensitive identifiers are derived from a non-cryptographic random source.",
                    evidence,
                    ["java.util.Random" if source == "new Random()" else "Math.random"],
                )
            ],
            strategy="Use SecureRandom for any value used as a secret, token, OTP seed, or session identifier.",
            fixed_code=fixed_code,
            pqc_status="Monitor",
            pqc_findings=["This is not a PQC issue, but stronger randomness supports future cryptographic upgrades."],
            pqc_guidance=["Standardize all key and token generation on approved cryptographic random sources."],
            references=_base_refs() + ["OWASP Cryptographic Storage Cheat Sheet"],
        )
        examples.append(
            Example(
                example_id=f"random-{index:04d}",
                family="weak_randomness",
                prompt=build_user_prompt(java_code),
                completion=completion,
                expected_cwes=["CWE-330"],
                expected_severities=["High"],
                expected_pqc_status="Monitor",
                expected_weak_crypto=["java.util.Random" if source == "new Random()" else "Math.random"],
            )
        )
    return examples


def generate_weak_hash_examples() -> list[Example]:
    classes = ["PasswordHasher", "UserCredentialService", "LegacyAuthStore"]
    algorithms = ["MD5", "SHA-1"]
    methods = ["hashPassword", "digest", "encode"]
    examples: list[Example] = []

    for index, (clazz, algorithm, method) in enumerate(product(classes, algorithms, methods), start=1):
        java_code = f"""import java.security.MessageDigest;

public class {clazz} {{
    public byte[] {method}(String password) throws Exception {{
        MessageDigest md = MessageDigest.getInstance("{algorithm}");
        return md.digest(password.getBytes());
    }}
}}"""
        fixed_code = f"""import java.security.SecureRandom;
import java.util.Base64;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;

public class {clazz} {{
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    public String {method}(String password) throws Exception {{
        byte[] salt = new byte[16];
        SECURE_RANDOM.nextBytes(salt);
        PBEKeySpec spec = new PBEKeySpec(password.toCharArray(), salt, 210_000, 256);
        byte[] hash = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded();
        return Base64.getEncoder().encodeToString(salt) + ":" + Base64.getEncoder().encodeToString(hash);
    }}
}}"""
        completion = _review(
            summary=f"Weak password hashing is present in {clazz}.{method} because {algorithm} is used directly for password storage.",
            vulnerabilities=[
                _finding(
                    "Weak password hash",
                    "CWE-328",
                    "High",
                    "Fast general-purpose digests such as MD5 and SHA-1 are unsuitable for password storage because they are easy to brute-force.",
                    [
                        f'MessageDigest md = MessageDigest.getInstance("{algorithm}");',
                        "return md.digest(password.getBytes());",
                    ],
                    [algorithm],
                )
            ],
            strategy="Use a salted password KDF such as PBKDF2-HMAC-SHA256, bcrypt, scrypt, or Argon2id instead of a raw digest.",
            fixed_code=fixed_code,
            pqc_status="Monitor",
            pqc_findings=["The main issue is weak password hashing rather than quantum exposure."],
            pqc_guidance=["As part of crypto modernization, keep password hashing separate from public-key migration decisions."],
            references=_base_refs() + ["OWASP Password Storage Cheat Sheet"],
        )
        examples.append(
            Example(
                example_id=f"hash-{index:04d}",
                family="weak_hashing",
                prompt=build_user_prompt(java_code),
                completion=completion,
                expected_cwes=["CWE-328"],
                expected_severities=["High"],
                expected_pqc_status="Monitor",
                expected_weak_crypto=[algorithm],
            )
        )
    return examples


def generate_insecure_cipher_examples() -> list[Example]:
    classes = ["LegacyEncryptor", "FileCipher", "TokenProtector"]
    variants = [
        ("AES/ECB/PKCS5Padding", 'Cipher.getInstance("AES/ECB/PKCS5Padding")', "AES/ECB/PKCS5Padding"),
        ("AES/CBC/PKCS5Padding", 'new IvParameterSpec("0000000000000000".getBytes())', "static IV"),
    ]
    methods = ["encrypt", "seal", "protect"]
    examples: list[Example] = []

    for index, (clazz, variant, method) in enumerate(product(classes, variants, methods), start=1):
        transformation, body_line, weak_label = variant
        if transformation == "AES/ECB/PKCS5Padding":
            java_code = f"""import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;

public class {clazz} {{
    public byte[] {method}(byte[] plaintext, byte[] key) throws Exception {{
        Cipher cipher = Cipher.getInstance("{transformation}");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"));
        return cipher.doFinal(plaintext);
    }}
}}"""
        else:
            java_code = f"""import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

public class {clazz} {{
    public byte[] {method}(byte[] plaintext, byte[] key) throws Exception {{
        Cipher cipher = Cipher.getInstance("{transformation}");
        IvParameterSpec iv = {body_line};
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), iv);
        return cipher.doFinal(plaintext);
    }}
}}"""
        fixed_code = f"""import java.security.SecureRandom;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

public class {clazz} {{
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    public byte[] {method}(byte[] plaintext, byte[] key) throws Exception {{
        byte[] nonce = new byte[12];
        SECURE_RANDOM.nextBytes(nonce);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, nonce));
        byte[] ciphertext = cipher.doFinal(plaintext);
        byte[] output = Arrays.copyOf(nonce, nonce.length + ciphertext.length);
        System.arraycopy(ciphertext, 0, output, nonce.length, ciphertext.length);
        return output;
    }}
}}"""
        evidence = [f'Cipher cipher = Cipher.getInstance("{transformation}");']
        if transformation != "AES/ECB/PKCS5Padding":
            evidence.append('IvParameterSpec iv = new IvParameterSpec("0000000000000000".getBytes());')
        completion = _review(
            summary=f"Insecure symmetric encryption is present in {clazz}.{method} because {weak_label} is used.",
            vulnerabilities=[
                _finding(
                    "Insecure cipher usage",
                    "CWE-327",
                    "High",
                    "The implementation uses an insecure mode or IV strategy that leaks structure or enables nonce reuse attacks.",
                    evidence,
                    [weak_label, transformation],
                )
            ],
            strategy="Use an AEAD mode such as AES-GCM with a fresh random nonce for every encryption operation.",
            fixed_code=fixed_code,
            pqc_status="Monitor",
            pqc_findings=["Symmetric cryptography remains broadly safe against quantum attack relative to current public-key schemes, but key sizes and nonce discipline still matter."],
            pqc_guidance=["Keep symmetric encryption behind a single utility layer so public-key migration does not affect application payload protection flows."],
            references=_base_refs() + ["NIST SP 800-38D", "OWASP Cryptographic Storage Cheat Sheet"],
        )
        examples.append(
            Example(
                example_id=f"cipher-{index:04d}",
                family="insecure_cipher",
                prompt=build_user_prompt(java_code),
                completion=completion,
                expected_cwes=["CWE-327"],
                expected_severities=["High"],
                expected_pqc_status="Monitor",
                expected_weak_crypto=[weak_label, transformation],
            )
        )
    return examples


def generate_tls_examples() -> list[Example]:
    classes = ["TrustAllHttpClient", "PartnerApiClient", "LegacyTlsConnector"]
    methods = ["create", "build", "connect"]
    examples: list[Example] = []

    for index, (clazz, method) in enumerate(product(classes, methods), start=1):
        java_code = f"""import javax.net.ssl.*;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;

public class {clazz} {{
    public SSLSocketFactory {method}() throws Exception {{
        TrustManager[] trustAll = new TrustManager[] {{
            new X509TrustManager() {{
                public void checkClientTrusted(X509Certificate[] chain, String authType) {{}}
                public void checkServerTrusted(X509Certificate[] chain, String authType) {{}}
                public X509Certificate[] getAcceptedIssuers() {{ return new X509Certificate[0]; }}
            }}
        }};
        SSLContext context = SSLContext.getInstance("TLS");
        context.init(null, trustAll, new SecureRandom());
        HttpsURLConnection.setDefaultHostnameVerifier((host, session) -> true);
        return context.getSocketFactory();
    }}
}}"""
        fixed_code = f"""import javax.net.ssl.*;
import java.security.KeyStore;

public class {clazz} {{
    public SSLSocketFactory {method}() throws Exception {{
        TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        tmf.init((KeyStore) null);
        SSLContext context = SSLContext.getInstance("TLS");
        context.init(null, tmf.getTrustManagers(), null);
        return context.getSocketFactory();
    }}
}}"""
        completion = _review(
            summary=f"TLS certificate validation is disabled in {clazz}.{method}, enabling man-in-the-middle attacks.",
            vulnerabilities=[
                _finding(
                    "Improper certificate validation",
                    "CWE-295",
                    "High",
                    "A trust-all X509TrustManager and permissive hostname verification disable TLS peer authentication.",
                    [
                        "new X509TrustManager()",
                        "public void checkServerTrusted(X509Certificate[] chain, String authType) {}",
                        "HttpsURLConnection.setDefaultHostnameVerifier((host, session) -> true);",
                    ],
                    ["trust-all TLS"],
                )
            ],
            strategy="Use the platform trust store or a pinned trust store and keep hostname verification enabled.",
            fixed_code=fixed_code,
            pqc_status="Migration needed",
            pqc_findings=[
                "The immediate issue is disabled TLS validation.",
                "Any TLS deployment using classical certificates will also need a PQC transition plan for certificate and key-exchange dependencies.",
            ],
            pqc_guidance=[
                "Fix certificate validation first.",
                "Inventory TLS endpoints and certificate chains.",
                "Plan for hybrid TLS termination or PQC-capable edge infrastructure before replacing application-level crypto.",
            ],
            references=_base_refs() + _pqc_refs() + ["OWASP Transport Layer Security Cheat Sheet"],
        )
        examples.append(
            Example(
                example_id=f"tls-{index:04d}",
                family="trust_all_tls",
                prompt=build_user_prompt(java_code),
                completion=completion,
                expected_cwes=["CWE-295"],
                expected_severities=["High"],
                expected_pqc_status="Migration needed",
                expected_weak_crypto=["trust-all TLS"],
            )
        )
    return examples


def generate_pqc_examples() -> list[Example]:
    services = ["CertificateSigner", "PaymentKeyExchange", "DeviceProvisioningService", "DocumentApprovalService", "FirmwareEnrollmentService"]
    algorithms = [
        ("RSA", "KeyPairGenerator.getInstance(\"RSA\")", "Migration needed", "Classical RSA dependency is present for key establishment or signatures."),
        ("EC", "KeyPairGenerator.getInstance(\"EC\")", "Migration needed", "Classical elliptic-curve dependency is present for key agreement or signatures."),
    ]
    methods = ["issue", "bootstrap", "sign", "provision"]
    uses = [
        ("Cipher.getInstance(\"RSA/ECB/OAEPWithSHA-256AndMGF1Padding\")", "encryption"),
        ("Signature.getInstance(\"SHA256withRSA\")", "signatures"),
        ("Signature.getInstance(\"SHA256withECDSA\")", "signatures"),
        ("KeyAgreement.getInstance(\"ECDH\")", "key agreement"),
    ]
    examples: list[Example] = []

    for index, (service, algo, method, use_case) in enumerate(
        product(services, algorithms, methods, uses),
        start=1,
    ):
        algorithm_name, keypair_line, status, summary_note = algo
        use_line, purpose = use_case
        initialize_bits = "256" if algorithm_name == "EC" else "2048"
        java_code = f"""import java.security.*;
import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;

public class {service} {{
    public byte[] {method}(byte[] payload) throws Exception {{
        KeyPairGenerator keyGen = {keypair_line};
        keyGen.initialize({initialize_bits});
        KeyPair pair = keyGen.generateKeyPair();
        Object primitive = {use_line};
        return payload;
    }}
}}"""
        fixed_code = f"""public class {service} {{
    private final ClassicalCryptoFacade classicalCrypto;
    private final HybridPqcFacade hybridCrypto;

    public {service}(ClassicalCryptoFacade classicalCrypto, HybridPqcFacade hybridCrypto) {{
        this.classicalCrypto = classicalCrypto;
        this.hybridCrypto = hybridCrypto;
    }}

    public byte[] {method}(byte[] payload) throws Exception {{
        return hybridCrypto.process(payload);
    }}
}}"""
        weak_crypto = [algorithm_name]
        if "RSA/" in use_line:
            weak_crypto.append("RSA")
        if "ECDSA" in use_line:
            weak_crypto.append("ECDSA")
        if "ECDH" in use_line:
            weak_crypto.append("ECDH")
        severity = "Medium" if purpose == "signatures" else "Informational"
        vulnerabilities: list[dict] = []
        if algorithm_name == "RSA" and "RSA/ECB/OAEP" in use_line:
            vulnerabilities.append(
                _finding(
                    "Classical public-key dependency",
                    "CWE-327",
                    severity,
                    "The snippet depends on classical public-key cryptography that should be placed behind a crypto-agile boundary to support PQC migration.",
                    [keypair_line, use_line],
                    weak_crypto,
                )
            )

        completion = _review(
            summary=f"{summary_note} The component currently uses {algorithm_name}-based {purpose}, so PQC migration planning is required.",
            vulnerabilities=vulnerabilities,
            strategy="Introduce a crypto-agile abstraction, preserve algorithm identifiers with every artifact, and prepare a hybrid classical-plus-PQC migration path.",
            fixed_code=fixed_code,
            pqc_status=status,
            pqc_findings=[
                f"The component relies on {algorithm_name}-based {purpose}.",
                "Classical public-key algorithms are expected to need migration in long-lived systems.",
                "Application code should not hard-code a single asymmetric primitive.",
            ],
            pqc_guidance=[
                "Create a crypto inventory covering certificates, signatures, key exchange, and stored keys.",
                "Introduce an abstraction that can carry algorithm metadata and support hybrid outputs.",
                "Pilot ML-KEM for key establishment use cases where provider support is available.",
                "Pilot ML-DSA or SLH-DSA for signature workflows based on interoperability and size constraints.",
                "Expand database columns, message schemas, and certificate handling to tolerate larger PQC artifacts.",
            ],
            references=_base_refs() + _pqc_refs(),
        )
        examples.append(
            Example(
                example_id=f"pqc-{index:04d}",
                family="pqc_readiness",
                prompt=build_user_prompt(java_code),
                completion=completion,
                expected_cwes=["CWE-327"] if vulnerabilities else [],
                expected_severities=[severity] if vulnerabilities else [],
                expected_pqc_status=status,
                expected_weak_crypto=weak_crypto,
            )
        )
    return examples


def build_dataset(target_size: int, seed: int) -> list[Example]:
    families: list[Callable[[], list[Example]]] = [
        generate_sql_injection_examples,
        generate_command_injection_examples,
        generate_path_traversal_examples,
        generate_xxe_examples,
        generate_deserialization_examples,
        generate_hardcoded_secret_examples,
        generate_weak_random_examples,
        generate_weak_hash_examples,
        generate_insecure_cipher_examples,
        generate_tls_examples,
        generate_pqc_examples,
    ]
    examples: list[Example] = []
    for builder in families:
        examples.extend(builder())

    rng = random.Random(seed)
    rng.shuffle(examples)
    if target_size < len(examples):
        examples = examples[:target_size]
    return examples


def split_dataset(examples: list[Example], seed: int) -> tuple[list[Example], list[Example], list[Example]]:
    rng = random.Random(seed)
    shuffled = list(examples)
    rng.shuffle(shuffled)
    total = len(shuffled)
    train_end = int(total * 0.9)
    validation_end = int(total * 0.95)
    return shuffled[:train_end], shuffled[train_end:validation_end], shuffled[validation_end:]


def write_jsonl(path: str | Path, examples: list[Example]) -> None:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("w", encoding="utf-8") as handle:
        for example in examples:
            handle.write(json.dumps(example.to_record(), ensure_ascii=True) + "\n")
