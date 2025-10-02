import os
import socket
import base64
import hashlib
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Dict, List, Optional, Tuple, Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa, ec, ed25519
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives.serialization import ssh

from performance_optimizer import (
    profiler, specification_cache, curve_cache,
    ThreadSafeLRUCache, ObjectPool, MemoryEfficientBuffer,
    StringOptimizer, BitManipulationOptimizer, ConcurrentBatchProcessor
)
from exceptions import SSHKeyGenerationError


class OptimizedKeyType(Enum):
    RSA = "rsa"
    ED25519 = "ed25519"
    ECDSA = "ecdsa"


class OptimizedHashType(Enum):
    SHA256 = "sha256"
    MD5 = "md5"


@dataclass
class OptimizedKeyConfig:
    key_type: OptimizedKeyType
    bits: int
    comment: Optional[str] = None
    passphrase: Optional[str] = None


@dataclass
class OptimizedKeyPair:
    private_key: str
    public_key: str
    fingerprint: str


@dataclass
class OptimizedKeySpecification:
    key_type: OptimizedKeyType
    default_bits: int
    valid_bits: Tuple[int, ...]  # Using tuple for immutability and faster lookup
    description: str


class OptimizedCurveRegistry:
    """Registry for ECDSA curves with caching for performance"""

    _curve_cache: Dict[int, Any] = {}
    _lock = None

    @classmethod
    def get_curve(cls, bits: int):
        """Get curve with caching to avoid repeated object creation"""
        if cls._lock is None:
            import threading
            cls._lock = threading.RLock()

        with cls._lock:
            if bits in cls._curve_cache:
                return cls._curve_cache[bits]

            curve_map = {
                256: ec.SECP256R1(),
                384: ec.SECP384R1(),
                521: ec.SECP521R1()
            }

            curve = curve_map.get(bits, ec.SECP256R1())
            cls._curve_cache[bits] = curve
            return curve


class OptimizedKeyGenerator:
    """High-performance SSH key generator with optimizations"""

    def __init__(self):
        self._buffer_pool = ObjectPool(
            factory=lambda: MemoryEfficientBuffer(),
            max_size=10
        )
        self._comment_cache = ThreadSafeLRUCache(max_size=32)
        self._backend_pool = ObjectPool(
            factory=lambda: default_backend(),
            max_size=5
        )

    @profiler.profile("generate_key_pair")
    def generate_key_pair(self, config: OptimizedKeyConfig) -> OptimizedKeyPair:
        """Generate SSH key pair with performance optimizations"""
        # Get backend from pool
        backend = self._backend_pool.acquire()
        try:
            # Generate private key
            private_key = self._generate_private_key(config, backend)

            # Create key pair
            return self._create_key_pair_optimized(private_key, config, backend)
        finally:
            self._backend_pool.release(backend)

    def _generate_private_key(self, config: OptimizedKeyConfig, backend) -> Any:
        """Generate private key with optimized algorithm selection"""
        if config.key_type == OptimizedKeyType.RSA:
            return rsa.generate_private_key(
                public_exponent=65537,
                key_size=config.bits,
                backend=backend
            )
        elif config.key_type == OptimizedKeyType.ED25519:
            return ed25519.Ed25519PrivateKey.generate()
        elif config.key_type == OptimizedKeyType.ECDSA:
            curve = OptimizedCurveRegistry.get_curve(config.bits)
            return ec.generate_private_key(curve=curve, backend=backend)
        else:
            raise SSHKeyGenerationError(f"Unsupported key type: {config.key_type}")

    @profiler.profile("create_key_pair")
    def _create_key_pair_optimized(
        self,
        private_key,
        config: OptimizedKeyConfig,
        backend
    ) -> OptimizedKeyPair:
        """Create key pair with optimized serialization"""
        # Use buffer pool for memory efficiency
        buffer = self._buffer_pool.acquire()
        try:
            # Generate public key
            public_key = private_key.public_key()
            public_key_ssh = ssh.serialize_ssh_public_key(public_key)

            # Get comment with caching
            comment = config.comment or self._get_cached_comment()

            # The serialized SSH public key is already in the correct format
            # It contains: key_type + space + key_data
            public_key_str = public_key_ssh.decode('ascii')
            public_key_openssh = f"{public_key_str} {comment}"

            # Optimized private key serialization
            encryption = self._get_encryption(config.passphrase)
            private_key_pem = self._serialize_private_key_optimized(
                private_key, encryption, buffer
            )

            # Calculate fingerprint
            fingerprint = self._calculate_fingerprint_optimized(public_key_openssh)

            return OptimizedKeyPair(
                private_key=private_key_pem,
                public_key=public_key_openssh,
                fingerprint=fingerprint
            )
        finally:
            self._buffer_pool.release(buffer)

    def _get_cached_comment(self) -> str:
        """Get cached comment to avoid repeated system calls"""
        cache_key = "default_comment"
        cached_comment = self._comment_cache.get(cache_key)

        if cached_comment is None:
            username = os.getenv("USER", os.getenv("USERNAME", "user"))
            hostname = socket.gethostname()
            cached_comment = f"{username}@{hostname}"
            self._comment_cache.put(cache_key, cached_comment)

        return cached_comment

    def _get_encryption(self, passphrase: Optional[str]):
        """Get encryption algorithm"""
        if passphrase:
            return serialization.BestAvailableEncryption(passphrase.encode())
        return serialization.NoEncryption()

    def _serialize_private_key_optimized(
        self,
        private_key,
        encryption,
        buffer: MemoryEfficientBuffer
    ) -> str:
        """Optimized private key serialization using buffer pool"""
        private_key_bytes = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.OpenSSH,
            encryption_algorithm=encryption
        )

        return private_key_bytes.decode('ascii')

    @profiler.profile("calculate_fingerprint")
    def _calculate_fingerprint_optimized(
        self,
        public_key: str,
        hash_type: OptimizedHashType = OptimizedHashType.SHA256
    ) -> str:
        """Optimized fingerprint calculation"""
        parts = public_key.split()
        if len(parts) < 2:
            raise SSHKeyGenerationError("Invalid public key format")

        # Optimized base64 decoding
        key_data = base64.b64decode(parts[1])

        if hash_type == OptimizedHashType.SHA256:
            hash_obj = hashlib.sha256(key_data)
            hash_b64 = StringOptimizer.fast_base64_encode(hash_obj.digest())
            return f"SHA256:{hash_b64}"
        elif hash_type == OptimizedHashType.MD5:
            hash_obj = hashlib.md5(key_data)
            hash_hex = hash_obj.hexdigest()
            # Optimized hex formatting
            formatted_hash = ':'.join([
                hash_hex[i:i+2] for i in range(0, len(hash_hex), 2)
            ])
            return f"MD5:{formatted_hash}"
        else:
            raise SSHKeyGenerationError(f"Unsupported hash type: {hash_type}")


class OptimizedKeyGeneratorFactory:
    """High-performance factory with caching and optimizations"""

    _specifications: Dict[OptimizedKeyType, OptimizedKeySpecification] = {
        OptimizedKeyType.RSA: OptimizedKeySpecification(
            key_type=OptimizedKeyType.RSA,
            default_bits=2048,
            valid_bits=(2048, 3072, 4096),  # Tuple for faster lookup
            description="RSA key"
        ),
        OptimizedKeyType.ED25519: OptimizedKeySpecification(
            key_type=OptimizedKeyType.ED25519,
            default_bits=256,
            valid_bits=(256,),
            description="Ed25519 key"
        ),
        OptimizedKeyType.ECDSA: OptimizedKeySpecification(
            key_type=OptimizedKeyType.ECDSA,
            default_bits=256,
            valid_bits=(256, 384, 521),
            description="ECDSA key"
        ),
    }

    _generator_cache: Dict[OptimizedKeyType, OptimizedKeyGenerator] = {}
    _lock = None

    @classmethod
    def get_specification(cls, key_type: OptimizedKeyType) -> OptimizedKeySpecification:
        """Get specification with caching"""
        cache_key = f"spec_{key_type.value}"
        cached_spec = specification_cache.get(cache_key)

        if cached_spec is None:
            spec = cls._specifications[key_type]
            specification_cache.put(cache_key, spec)
            cached_spec = spec

        return cached_spec

    @classmethod
    def validate_bits(cls, key_type: OptimizedKeyType, bits: int) -> bool:
        """Optimized validation using tuple membership (O(1) average)"""
        spec = cls.get_specification(key_type)
        return bits in spec.valid_bits

    @classmethod
    def create_generator(cls, key_type: OptimizedKeyType) -> OptimizedKeyGenerator:
        """Create generator with caching for singleton pattern"""
        if cls._lock is None:
            import threading
            cls._lock = threading.RLock()

        with cls._lock:
            if key_type in cls._generator_cache:
                return cls._generator_cache[key_type]

            generator = OptimizedKeyGenerator()
            cls._generator_cache[key_type] = generator
            return generator


class OptimizedBatchKeyGenerator:
    """High-performance batch key generation"""

    def __init__(self, max_workers: int = None):
        self.batch_processor = ConcurrentBatchProcessor(max_workers)

    def generate_batch(
        self,
        configs: List[OptimizedKeyConfig],
        batch_size: int = 10
    ) -> List[OptimizedKeyPair]:
        """Generate multiple keys in parallel"""
        def create_task(config: OptimizedKeyConfig):
            generator = OptimizedKeyGeneratorFactory.create_generator(config.key_type)
            return generator.generate_key_pair(config)

        tasks = [lambda c=config: create_task(c) for config in configs]
        return self.batch_processor.process_batch(tasks, batch_size)

    def shutdown(self):
        """Cleanup resources"""
        self.batch_processor.shutdown()


class OptimizedSSHService:
    """High-performance SSH key service"""

    def __init__(self):
        self._file_buffer_pool = ObjectPool(
            factory=lambda: MemoryEfficientBuffer(),
            max_size=5
        )

    @profiler.profile("generate_key_pair")
    def generate_key_pair(self, config: OptimizedKeyConfig) -> OptimizedKeyPair:
        """Generate SSH key pair with performance optimizations"""
        # Validate configuration
        self._validate_config_optimized(config)

        # Create generator and generate key pair
        generator = OptimizedKeyGeneratorFactory.create_generator(config.key_type)
        return generator.generate_key_pair(config)

    @profiler.profile("save_key_pair")
    def save_key_pair(
        self,
        key_pair: OptimizedKeyPair,
        filename: Path,
        save_private: bool = True
    ) -> None:
        """Save key pair with optimized file operations"""
        if save_private:
            self._write_private_key_optimized(key_pair.private_key, filename)

        self._write_public_key_optimized(key_pair.public_key, Path(str(filename) + ".pub"))

    def _write_private_key_optimized(self, content: str, filename: Path) -> None:
        """Optimized private key writing with direct system calls"""
        filename.touch(mode=0o600, exist_ok=True)

        # Use buffer pool for memory efficiency
        buffer = self._file_buffer_pool.acquire()
        try:
            buffer.clear()
            buffer.append(content.encode())
            with open(filename, 'wb') as f:
                f.write(buffer.to_bytes())
        finally:
            self._file_buffer_pool.release(buffer)

        filename.chmod(0o600)

    def _write_public_key_optimized(self, content: str, filename: Path) -> None:
        """Optimized public key writing"""
        filename.touch(mode=0o644, exist_ok=True)

        # Use buffer pool for memory efficiency
        buffer = self._file_buffer_pool.acquire()
        try:
            buffer.clear()
            buffer.append((content + '\n').encode())
            with open(filename, 'wb') as f:
                f.write(buffer.to_bytes())
        finally:
            self._file_buffer_pool.release(buffer)

        filename.chmod(0o644)

    def _validate_config_optimized(self, config: OptimizedKeyConfig) -> None:
        """Optimized configuration validation"""
        if not OptimizedKeyGeneratorFactory.validate_bits(config.key_type, config.bits):
            spec = OptimizedKeyGeneratorFactory.get_specification(config.key_type)
            raise SSHKeyGenerationError(
                f"Invalid bit size {config.bits} for {config.key_type.value.upper()} keys. "
                f"Valid sizes: {', '.join(map(str, spec.valid_bits))}"
            )

    @staticmethod
    def get_performance_metrics() -> Dict[str, Any]:
        """Get performance metrics"""
        return {
            "cache_hit_rates": {
                "specification": specification_cache.get_hit_rate(),
                "curve": curve_cache.get_hit_rate(),
            },
            "profiler_metrics": profiler.get_all_metrics()
        }

    @staticmethod
    def clear_caches() -> None:
        """Clear all caches"""
        specification_cache.clear()
        curve_cache.clear()
        OptimizedCurveRegistry._curve_cache.clear()
        OptimizedKeyGeneratorFactory._generator_cache.clear()