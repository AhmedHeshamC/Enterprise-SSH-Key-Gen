from abc import ABC, abstractmethod
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Dict, List, Optional, Protocol

import hashlib
import base64
import os
import socket

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa, ec, ed25519
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives.serialization import ssh


class KeyType(Enum):
    RSA = "rsa"
    ED25519 = "ed25519"
    ECDSA = "ecdsa"


class HashType(Enum):
    SHA256 = "sha256"
    MD5 = "md5"


@dataclass
class KeyConfig:
    key_type: KeyType
    bits: int
    comment: Optional[str] = None
    passphrase: Optional[str] = None


@dataclass
class KeyPair:
    private_key: str
    public_key: str
    fingerprint: str


@dataclass
class KeySpecification:
    key_type: KeyType
    default_bits: int
    valid_bits: List[int]
    description: str


class IKeyGenerator(Protocol):
    def generate_key_pair(self, config: KeyConfig) -> KeyPair:
        ...


class BaseKeyGenerator(ABC):
    def __init__(self, backend=default_backend()):
        self.backend = backend

    @abstractmethod
    def generate_key_pair(self, config: KeyConfig) -> KeyPair:
        pass

    def _create_key_pair(self, private_key, config: KeyConfig) -> KeyPair:
        public_key = private_key.public_key()

        # Serialize to OpenSSH format directly
        public_key_ssh = ssh.serialize_ssh_public_key(public_key)

        # The serialized SSH public key is already in the correct format
        # It contains: key_type + space + key_data
        public_key_str = public_key_ssh.decode('ascii')

        comment = config.comment or self._get_default_comment()
        public_key_openssh = f"{public_key_str} {comment}"

        encryption = self._get_encryption(config.passphrase)
        private_key_pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.OpenSSH,
            encryption_algorithm=encryption
        ).decode('ascii')

        fingerprint = self._calculate_fingerprint(public_key_openssh)

        return KeyPair(
            private_key=private_key_pem,
            public_key=public_key_openssh,
            fingerprint=fingerprint
        )

    def _get_default_comment(self) -> str:
        username = os.getenv("USER", os.getenv("USERNAME", "user"))
        hostname = socket.gethostname()
        return f"{username}@{hostname}"

    def _get_encryption(self, passphrase: Optional[str]):
        return serialization.BestAvailableEncryption(passphrase.encode()) if passphrase else serialization.NoEncryption()

    def _calculate_fingerprint(self, public_key: str, hash_type: HashType = HashType.SHA256) -> str:
        parts = public_key.split()
        if len(parts) < 2:
            raise ValueError("Invalid public key format")

        key_data = base64.b64decode(parts[1])

        if hash_type == HashType.SHA256:
            hash_obj = hashlib.sha256(key_data)
            hash_b64 = base64.b64encode(hash_obj.digest()).decode('ascii')
            return f"SHA256:{hash_b64}"
        elif hash_type == HashType.MD5:
            hash_obj = hashlib.md5(key_data)
            hash_hex = hash_obj.hexdigest()
            formatted_hash = ':'.join([hash_hex[i:i+2] for i in range(0, len(hash_hex), 2)])
            return f"MD5:{formatted_hash}"
        else:
            raise ValueError(f"Unsupported hash type: {hash_type}")


class RSAKeyGenerator(BaseKeyGenerator):
    def generate_key_pair(self, config: KeyConfig) -> KeyPair:
        private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=config.bits,
            backend=self.backend
        )
        return self._create_key_pair(private_key, config)


class Ed25519KeyGenerator(BaseKeyGenerator):
    def generate_key_pair(self, config: KeyConfig) -> KeyPair:
        private_key = ed25519.Ed25519PrivateKey.generate()
        return self._create_key_pair(private_key, config)


class ECDSAKeyGenerator(BaseKeyGenerator):
    def generate_key_pair(self, config: KeyConfig) -> KeyPair:
        curve_map = {
            256: ec.SECP256R1(),
            384: ec.SECP384R1(),
            521: ec.SECP521R1()
        }
        curve = curve_map.get(config.bits, ec.SECP256R1())
        private_key = ec.generate_private_key(curve=curve, backend=self.backend)
        return self._create_key_pair(private_key, config)


class KeyGeneratorFactory:
    _generators: Dict[KeyType, type] = {
        KeyType.RSA: RSAKeyGenerator,
        KeyType.ED25519: Ed25519KeyGenerator,
        KeyType.ECDSA: ECDSAKeyGenerator,
    }

    _specifications: Dict[KeyType, KeySpecification] = {
        KeyType.RSA: KeySpecification(
            key_type=KeyType.RSA,
            default_bits=2048,
            valid_bits=[2048, 3072, 4096],
            description="RSA key"
        ),
        KeyType.ED25519: KeySpecification(
            key_type=KeyType.ED25519,
            default_bits=256,
            valid_bits=[256],
            description="Ed25519 key"
        ),
        KeyType.ECDSA: KeySpecification(
            key_type=KeyType.ECDSA,
            default_bits=256,
            valid_bits=[256, 384, 521],
            description="ECDSA key"
        ),
    }

    @classmethod
    def create_generator(cls, key_type: KeyType) -> IKeyGenerator:
        generator_class = cls._generators.get(key_type)
        if not generator_class:
            raise ValueError(f"Unsupported key type: {key_type}")
        return generator_class()

    @classmethod
    def get_specification(cls, key_type: KeyType) -> KeySpecification:
        return cls._specifications[key_type]

    @classmethod
    def validate_bits(cls, key_type: KeyType, bits: int) -> bool:
        spec = cls.get_specification(key_type)
        return bits in spec.valid_bits

    @classmethod
    def register_generator(cls, key_type: KeyType, generator_class: type, specification: KeySpecification):
        cls._generators[key_type] = generator_class
        cls._specifications[key_type] = specification


class FilePermissionManager:
    PRIVATE_KEY_PERMISSIONS = 0o600
    PUBLIC_KEY_PERMISSIONS = 0o644

    @staticmethod
    def write_private_key(content: str, filename: Path) -> None:
        filename.touch(mode=FilePermissionManager.PRIVATE_KEY_PERMISSIONS, exist_ok=True)
        with open(filename, 'w') as f:
            f.write(content)
        filename.chmod(FilePermissionManager.PRIVATE_KEY_PERMISSIONS)

    @staticmethod
    def write_public_key(content: str, filename: Path) -> None:
        filename.touch(mode=FilePermissionManager.PUBLIC_KEY_PERMISSIONS, exist_ok=True)
        with open(filename, 'w') as f:
            f.write(content + '\n')
        filename.chmod(FilePermissionManager.PUBLIC_KEY_PERMISSIONS)


class SSHKeyValidator:
    SUPPORTED_PUBLIC_KEY_TYPES = [
        'ssh-rsa', 'ssh-ed25519', 'ecdsa-sha2-nistp256',
        'ecdsa-sha2-nistp384', 'ecdsa-sha2-nistp521'
    ]

    @staticmethod
    def validate_key_file(filename: Path) -> bool:
        try:
            with open(filename, 'r') as f:
                content = f.read()
            return SSHKeyValidator._validate_content(content, filename)
        except Exception:
            return False

    @staticmethod
    def _validate_content(content: str, filename: Path) -> bool:
        if filename.suffix == '.pub':
            return SSHKeyValidator._validate_public_key(content)
        else:
            return SSHKeyValidator._validate_private_key(content)

    @staticmethod
    def _validate_public_key(content: str) -> bool:
        parts = content.strip().split()
        return len(parts) >= 2 and parts[0] in SSHKeyValidator.SUPPORTED_PUBLIC_KEY_TYPES

    @staticmethod
    def _validate_private_key(content: str) -> bool:
        return '-----BEGIN' in content and '-----END' in content


class SSHKeyService:
    def __init__(self, file_manager: FilePermissionManager = None, validator: SSHKeyValidator = None):
        self.file_manager = file_manager or FilePermissionManager()
        self.validator = validator or SSHKeyValidator()

    def generate_key_pair(self, config: KeyConfig) -> KeyPair:
        self._validate_config(config)
        generator = KeyGeneratorFactory.create_generator(config.key_type)
        return generator.generate_key_pair(config)

    def save_key_pair(self, key_pair: KeyPair, filename: Path, save_private: bool = True) -> None:
        if save_private:
            self.file_manager.write_private_key(key_pair.private_key, filename)
        self.file_manager.write_public_key(key_pair.public_key, Path(str(filename) + ".pub"))

    def _validate_config(self, config: KeyConfig) -> None:
        if not KeyGeneratorFactory.validate_bits(config.key_type, config.bits):
            spec = KeyGeneratorFactory.get_specification(config.key_type)
            raise ValueError(
                f"Invalid bit size {config.bits} for {config.key_type.value.upper()} keys. "
                f"Valid sizes: {', '.join(map(str, spec.valid_bits))}"
            )