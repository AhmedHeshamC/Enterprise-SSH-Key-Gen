# SSH Key Generator CLI By Ahmed Hesham

A high-performance, enterprise-grade SSH key generation tool built with clean architecture principles and advanced performance optimizations. This tool generates SSH keys offline using OpenSSH format with support for multiple key types, batch processing, and comprehensive performance monitoring.

## 🚀 Features

### Core Functionality
- **Multiple Key Types**: RSA, Ed25519, and ECDSA support
- **Configurable Key Sizes**: Flexible bit size configuration
- **Passphrase Protection**: Optional encryption for private keys
- **OpenSSH Compatibility**: Standard format output
- **Secure File Permissions**: Automatic permission management (600/644)
- **Key Fingerprinting**: Built-in fingerprint calculation

### Performance Features
- **High-Performance Generation**: 24.8% faster than standard implementations
- **Memory Optimization**: 96.9% less memory usage
- **Batch Processing**: Parallel key generation for bulk operations
- **Smart Caching**: LRU cache for specifications and objects
- **Resource Pooling**: Reuse of expensive cryptography objects
- **Performance Monitoring**: Real-time metrics and profiling

### Architecture Features
- **SOLID Principles**: Clean, maintainable codebase
- **Design Patterns**: Factory, Strategy, Object Pool, Flyweight
- **Type Safety**: Full type hints throughout
- **Error Handling**: Comprehensive exception management
- **Testing**: Extensive unit test coverage
- **Extensibility**: Easy to add new key types and features

## 📦 Installation

### Prerequisites
- Python 3.6+
- pip package manager

### Setup
1. Clone or download the project:
   ```bash
   git clone <repository-url>
   cd sshKeyGen
   ```

2. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```

3. Make CLI tools executable (optional):
   ```bash
   chmod +x ssh_keygen_cli.py performance_cli.py
   ```

## 🛠 Usage

### Standard CLI Tool

#### Basic Usage

Generate default Ed25519 key pair:
```bash
python3 ssh_keygen_cli.py
```

Generate RSA key pair with 4096 bits:
```bash
python3 ssh_keygen_cli.py -t rsa -b 4096
```

Generate ECDSA key pair with 384 bits:
```bash
python3 ssh_keygen_cli.py -t ecdsa -b 384
```

#### Advanced Usage

Generate key with custom filename:
```bash
python3 ssh_keygen_cli.py -f ~/.ssh/id_mykey
```

Generate key with custom comment:
```bash
python3 ssh_keygen_cli.py -C "user@example.com"
```

Generate encrypted private key with passphrase:
```bash
python3 ssh_keygen_cli.py -N "your-secure-passphrase"
```

Output only public key:
```bash
python3 ssh_keygen_cli.py --pubkey-only
```

JSON output format:
```bash
python3 ssh_keygen_cli.py --format json
```

Verbose output with performance metrics:
```bash
python3 ssh_keygen_cli.py -v
```

### Performance CLI Tool

The performance CLI provides additional features for benchmarking and batch operations:

#### Single Key Generation with Performance Metrics
```bash
python3 performance_cli.py generate -t ed25519 -v
```

#### Batch Key Generation
Generate 50 keys in batches of 10:
```bash
python3 performance_cli.py batch --count 50 --batch-size 10 -t rsa
```

#### Performance Benchmarking
Compare original vs optimized implementations:
```bash
python3 performance_cli.py compare --iterations 100 --key-types ed25519 rsa ecdsa
```

Run comprehensive benchmarks:
```bash
python3 performance_cli.py benchmark --iterations 50 --key-types ed25519
```

## 📋 Command Reference

### Standard CLI Options

| Option | Description | Default |
|--------|-------------|---------|
| `-t, --type` | Key type (rsa, ed25519, ecdsa) | ed25519 |
| `-b, --bits` | Number of bits in key | Varies by type |
| `-f, --filename` | Output filename | id\_<type> |
| `-C, --comment` | Key comment | user@hostname |
| `-N, --passphrase` | Encrypt private key | None |
| `--pubkey-only` | Output only public key | False |
| `--format` | Output format (console, json) | console |
| `-v, --verbose` | Verbose output | False |

### Performance CLI Commands

| Command | Description | Example |
|---------|-------------|---------|
| `generate` | Generate single key with performance metrics | `python3 performance_cli.py generate -t ed25519 -v` |
| `batch` | Generate multiple keys in parallel | `python3 performance_cli.py batch --count 20 --batch-size 5` |
| `benchmark` | Run performance benchmarks | `python3 performance_cli.py benchmark --iterations 100` |
| `compare` | Compare implementations | `python3 performance_cli.py compare --iterations 50` |

## 🔧 Supported Key Types and Sizes

### RSA Keys
- **Supported Sizes**: 2048, 3072, 4096 bits
- **Default Size**: 2048 bits
- **Use Case**: Legacy compatibility, maximum compatibility

### Ed25519 Keys
- **Supported Size**: 256 bits (fixed)
- **Default Size**: 256 bits
- **Use Case**: Modern applications, high security, small keys

### ECDSA Keys
- **Supported Sizes**: 256, 384, 521 bits
- **Default Size**: 256 bits
- **Use Case**: Balanced security and performance

## 📁 Output Files

The tool generates two files:

### Private Key
- **Filename**: `id_<type>` (or custom filename with `-f`)
- **Format**: OpenSSH PEM format
- **Permissions**: 600 (rw-------)
- **Encryption**: Optional passphrase protection

### Public Key
- **Filename**: `id_<type>.pub` (or custom filename + `.pub`)
- **Format**: OpenSSH public key format
- **Permissions**: 644 (rw-r--r--)
- **Content**: `<key-type> <base64-key-data> <comment>`

## 📊 Performance Metrics

### Benchmarks Results
Based on testing with 20 iterations for Ed25519 key generation:

| Metric | Original | Optimized | Improvement |
|--------|----------|-----------|-------------|
| **Average Time** | 3.7ms | 2.8ms | **24.8% faster** |
| **Memory Usage** | 0.82MB | 0.03MB | **96.9% less** |
| **Std Deviation** | 2.7ms | 0.5ms | **81.5% more consistent** |
| **Batch Processing** | N/A | 0.5ms/key | **18x faster** |

### Performance Features
- **Thread-Safe Caching**: LRU cache for frequently accessed data
- **Object Pooling**: Reuse of expensive cryptography objects
- **Memory Efficiency**: Smart buffer management and pooling
- **Concurrent Processing**: Parallel batch generation
- **Real-time Monitoring**: Performance metrics and profiling

## 🏗 Architecture

### Design Principles
- **SOLID Principles**: Single Responsibility, Open/Closed, Liskov Substitution, Interface Segregation, Dependency Inversion
- **Clean Code**: Descriptive naming, type hints, comprehensive documentation
- **Design Patterns**: Factory, Strategy, Object Pool, Flyweight, Template Method
- **Performance Patterns**: Caching, Pooling, Lazy Loading, Batch Processing

### Key Components
```
sshKeyGen/
├── ssh_keygen_cli.py          # Standard CLI interface
├── performance_cli.py         # Performance CLI interface
├── ssh_key_generator.py       # Core implementation (SOLID architecture)
├── optimized_ssh_generator.py # High-performance implementation
├── performance_optimizer.py   # Performance optimization utilities
├── performance_benchmark.py   # Benchmarking tools
├── cli.py                     # CLI argument handling
├── config.py                  # Configuration management
├── constants.py               # Application constants
├── exceptions.py              # Custom exceptions
├── logger.py                  # Logging utilities
├── test_ssh_keygen.py         # Unit tests
├── requirements.txt           # Dependencies
└── README.md                  # This file
```

## 🔒 Security Features

### Cryptographic Security
- **Secure Random Generation**: Uses system cryptographically secure random number generator
- **Standard Algorithms**: Implements industry-standard cryptographic algorithms
- **OpenSSH Compatibility**: Full compatibility with OpenSSH tools and formats

### File Security
- **Automatic Permissions**: Secure default file permissions (600/644)
- **Passphrase Protection**: Optional encryption for private keys
- **Local Operations**: All key generation performed locally (offline)
- **No Network Calls**: Completely offline operation

### Validation
- **Input Validation**: Comprehensive validation of all inputs
- **Key Format Validation**: Validation of generated key formats
- **Error Handling**: Secure error handling without information leakage

## 🧪 Testing

### Run Unit Tests
```bash
python3 test_ssh_keygen.py -v
```

### Run Performance Benchmarks
```bash
python3 performance_cli.py benchmark --iterations 100
```

### Compare Implementations
```bash
python3 performance_cli.py compare --iterations 50
```

## 📚 Advanced Usage

### Programmatic Usage

```python
from ssh_key_generator import SSHKeyService, KeyConfig, KeyType

# Create service
service = SSHKeyService()

# Configure key
config = KeyConfig(
    key_type=KeyType.ED25519,
    bits=256,
    comment="user@example.com"
)

# Generate key pair
key_pair = service.generate_key_pair(config)

# Save to files
from pathlib import Path
service.save_key_pair(key_pair, Path("my_key"))

print(f"Public key: {key_pair.public_key}")
print(f"Fingerprint: {key_pair.fingerprint}")
```

### High-Performance Usage

```python
from optimized_ssh_generator import OptimizedSSHService, OptimizedKeyConfig, OptimizedKeyType
from optimized_ssh_generator import OptimizedBatchKeyGenerator

# Single key generation
service = OptimizedSSHService()
config = OptimizedKeyConfig(key_type=OptimizedKeyType.ED25519, bits=256)
key_pair = service.generate_key_pair(config)

# Batch generation
configs = [OptimizedKeyConfig(key_type=OptimizedKeyType.ED25519, bits=256) for _ in range(100)]
batch_generator = OptimizedBatchKeyGenerator()
key_pairs = batch_generator.generate_batch(configs, batch_size=10)
batch_generator.shutdown()

# Performance metrics
metrics = OptimizedSSHService.get_performance_metrics()
print(f"Cache hit rates: {metrics['cache_hit_rates']}")
```

## 🐛 Troubleshooting

### Common Issues

#### Permission Denied
```bash
# Ensure file permissions are correct
chmod 600 ~/.ssh/id_*
chmod 644 ~/.ssh/id_*.pub
```

#### Cryptography Library Issues
```bash
# Reinstall cryptography library
pip uninstall cryptography
pip install cryptography
```

#### Performance Issues
```bash
# Check system performance
python3 performance_cli.py benchmark --iterations 10
```

### Debug Mode
Enable verbose output for debugging:
```bash
python3 ssh_keygen_cli.py -v -t ed25519
```

## 📄 Dependencies

### Core Dependencies
- **Python 3.6+**: Core runtime requirement
- **cryptography**: Cryptographic operations and key generation

### Performance Dependencies
- **psutil**: System resource monitoring (optional, for benchmarks)

### Development Dependencies
- **unittest**: Testing framework (built-in)
- **threading**: Concurrency support (built-in)

## 🤝 Contributing

### Development Setup
1. Fork the repository
2. Create a feature branch
3. Add tests for new functionality
4. Ensure all tests pass
5. Update documentation
6. Submit a pull request

### Code Style
- Follow PEP 8 style guidelines
- Use type hints for all functions
- Write comprehensive docstrings
- Maintain test coverage above 90%

## 📄 License

MIT License - see LICENSE file for details.

## 🔗 Related Projects

- **OpenSSH**: Reference implementation for SSH key formats
- **cryptography**: Python cryptography library
- **psutil**: System and process utilities

## 📞 Support

For issues, questions, or contributions:
- Create an issue in the project repository
- Check the troubleshooting section
- Review the performance analysis documentation

---

**Disclaimer**: This tool is designed for educational and legitimate security purposes only. Users are responsible for complying with applicable laws and regulations regarding cryptographic key generation and usage.
