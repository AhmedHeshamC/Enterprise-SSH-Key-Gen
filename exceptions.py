class SSHKeyGenerationError(Exception):
    """Base exception for SSH key generation errors"""
    pass


class InvalidKeyTypeError(SSHKeyGenerationError):
    """Raised when an unsupported key type is requested"""
    pass


class InvalidBitSizeError(SSHKeyGenerationError):
    """Raised when an invalid bit size is provided for a key type"""
    pass


class FilePermissionError(SSHKeyGenerationError):
    """Raised when file permissions cannot be set correctly"""
    pass


class KeyFileValidationError(SSHKeyGenerationError):
    """Raised when key file validation fails"""
    pass


class ConfigurationError(SSHKeyGenerationError):
    """Raised when there's a configuration error"""
    pass