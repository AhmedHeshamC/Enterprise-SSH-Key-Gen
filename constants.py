from enum import Enum


class FilePermissions:
    PRIVATE_KEY = 0o600  # rw-------
    PUBLIC_KEY = 0o644   # rw-r--r--


class RSAConstants:
    PUBLIC_EXPONENT = 65537
    DEFAULT_BITS = 2048
    VALID_BITS = [2048, 3072, 4096]


class Ed25519Constants:
    BITS = 256  # Fixed size


class ECDSAConstants:
    DEFAULT_BITS = 256
    VALID_BITS = [256, 384, 521]
    CURVE_MAP = {
        256: "SECP256R1",
        384: "SECP384R1",
        521: "SECP521R1"
    }


class DefaultValues:
    KEY_TYPE = "ed25519"
    OUTPUT_FORMAT = "console"


class SupportedKeyTypes:
    RSA = "rsa"
    ED25519 = "ed25519"
    ECDSA = "ecdsa"

    ALL = [RSA, ED25519, ECDSA]


class SupportedPublicKeys:
    SSH_RSA = "ssh-rsa"
    SSH_ED25519 = "ssh-ed25519"
    ECDSA_NISTP256 = "ecdsa-sha2-nistp256"
    ECDSA_NISTP384 = "ecdsa-sha2-nistp384"
    ECDSA_NISTP521 = "ecdsa-sha2-nistp521"

    ALL = [
        SSH_RSA, SSH_ED25519,
        ECDSA_NISTP256, ECDSA_NISTP384, ECDSA_NISTP521
    ]


class OutputFormats:
    CONSOLE = "console"
    JSON = "json"

    ALL = [CONSOLE, JSON]


class ErrorMessages:
    INVALID_KEY_TYPE = "Unsupported key type: {key_type}"
    INVALID_BIT_SIZE = "Invalid bit size {bits} for {key_type} keys. Valid sizes: {valid_sizes}"
    INVALID_PUBLIC_KEY_FORMAT = "Invalid public key format"
    UNSUPPORTED_HASH_TYPE = "Unsupported hash type: {hash_type}"