from dataclasses import dataclass
from typing import Optional

from ssh_key_generator import KeyType
from constants import DefaultValues


@dataclass
class ApplicationConfig:
    key_type: KeyType
    bits: Optional[int] = None
    filename: Optional[str] = None
    comment: Optional[str] = None
    passphrase: Optional[str] = None
    pubkey_only: bool = False
    verbose: bool = False
    output_format: str = DefaultValues.OUTPUT_FORMAT

    def __post_init__(self):
        if isinstance(self.key_type, str):
            self.key_type = KeyType(self.key_type)


@dataclass
class KeySpecification:
    key_type: str
    default_bits: int
    valid_bits: list[int]
    description: str


class ConfigurationManager:
    @staticmethod
    def get_default_bits(key_type: KeyType) -> int:
        from constants import RSAConstants, Ed25519Constants, ECDSAConstants

        if key_type == KeyType.RSA:
            return RSAConstants.DEFAULT_BITS
        elif key_type == KeyType.ED25519:
            return Ed25519Constants.BITS
        elif key_type == KeyType.ECDSA:
            return ECDSAConstants.DEFAULT_BITS
        else:
            raise ValueError(f"Unknown key type: {key_type}")

    @staticmethod
    def get_valid_bits(key_type: KeyType) -> list[int]:
        from constants import RSAConstants, Ed25519Constants, ECDSAConstants

        if key_type == KeyType.RSA:
            return RSAConstants.VALID_BITS
        elif key_type == KeyType.ED25519:
            return [Ed25519Constants.BITS]
        elif key_type == KeyType.ECDSA:
            return ECDSAConstants.VALID_BITS
        else:
            raise ValueError(f"Unknown key type: {key_type}")

    @staticmethod
    def validate_bits(key_type: KeyType, bits: int) -> bool:
        valid_bits = ConfigurationManager.get_valid_bits(key_type)
        return bits in valid_bits