from abc import ABC, abstractmethod
from dataclasses import dataclass
from pathlib import Path
from typing import Optional, Tuple, Union
import os
import stat

from exceptions import SSHKeyGenerationError


@dataclass
class FileOperationResult:
    """Result of file operation with success status and details"""
    success: bool
    private_key_path: Optional[Path] = None
    public_key_path: Optional[Path] = None
    error_message: Optional[str] = None
    created_directories: list[Path] = None

    def __post_init__(self):
        if self.created_directories is None:
            self.created_directories = []


class IPathResolver(ABC):
    """Interface for resolving SSH key file paths"""

    @abstractmethod
    def resolve_paths(
        self,
        filename: Optional[str],
        directory: Optional[str],
        key_type: str
    ) -> Tuple[Path, Path]:
        """Resolve private and public key file paths"""
        pass


class IDirectoryManager(ABC):
    """Interface for directory operations"""

    @abstractmethod
    def ensure_directory_exists(self, directory: Path) -> FileOperationResult:
        """Ensure directory exists, create if necessary"""
        pass

    @abstractmethod
    def validate_directory(self, directory: Path) -> FileOperationResult:
        """Validate directory is accessible and writable"""
        pass


class IFilePathValidator(ABC):
    """Interface for validating file paths"""

    @abstractmethod
    def validate_filename(self, filename: str) -> FileOperationResult:
        """Validate filename is safe and allowed"""
        pass

    @abstractmethod
    def validate_path_security(self, path: Path) -> FileOperationResult:
        """Validate path for security concerns"""
        pass


class StandardPathResolver(IPathResolver):
    """Standard implementation of path resolution following OOP principles"""

    def __init__(
        self,
        directory_manager: IDirectoryManager = None,
        path_validator: IFilePathValidator = None
    ):
        self.directory_manager = directory_manager or StandardDirectoryManager()
        self.path_validator = path_validator or StandardFilePathValidator()

    def resolve_paths(
        self,
        filename: Optional[str],
        directory: Optional[str],
        key_type: str
    ) -> Tuple[Path, Path]:
        """Resolve private and public key file paths with proper validation"""

        # Resolve filenames first to determine the target directory
        private_path, public_path = self._resolve_filenames(
            filename, None, key_type  # Don't provide base_dir yet
        )

        # Use the directory of the resolved files for validation
        target_directory = private_path.parent

        # Validate and ensure target directory exists
        dir_result = self.directory_manager.ensure_directory_exists(target_directory)
        if not dir_result.success:
            raise SSHKeyGenerationError(f"Directory error: {dir_result.error_message}")

        # Re-resolve with proper base directory for consistency
        if filename and Path(filename).is_absolute():
            # Use absolute path as-is
            absolute_path = Path(filename).expanduser().resolve()
            private_path = absolute_path
            public_path = absolute_path.parent / f"{absolute_path.name}.pub"
        else:
            # Use relative or directory-based path
            base_dir = self._resolve_base_directory(directory)
            private_path, public_path = self._resolve_filenames(
                filename, base_dir, key_type
            )

        # Validate paths for security
        for path in [private_path, public_path]:
            validation_result = self.path_validator.validate_path_security(path)
            if not validation_result.success:
                raise SSHKeyGenerationError(f"Path validation error: {validation_result.error_message}")

        return private_path, public_path

    def _resolve_base_directory(self, directory: Optional[str]) -> Path:
        """Resolve the base directory for key storage"""
        if directory:
            base_dir = Path(directory).expanduser().resolve()
        else:
            base_dir = Path.cwd()

        return base_dir

    def _resolve_filenames(
        self,
        filename: Optional[str],
        base_dir: Optional[Path],
        key_type: str
    ) -> Tuple[Path, Path]:
        """Resolve private and public key file paths"""

        if filename:
            # Validate filename
            filename_result = self.path_validator.validate_filename(filename)
            if not filename_result.success:
                raise SSHKeyGenerationError(f"Filename validation error: {filename_result.error_message}")

            filename_path = Path(filename).expanduser()

            if filename_path.is_absolute():
                private_path = filename_path
                public_path = filename_path.parent / f"{filename_path.name}.pub"
            else:
                if base_dir is None:
                    base_dir = Path.cwd()
                private_path = base_dir / filename_path
                public_path = base_dir / f"{filename_path.name}.pub"
        else:
            # Use default filenames
            if base_dir is None:
                base_dir = Path.cwd()
            private_path = base_dir / f"id_{key_type}"
            public_path = base_dir / f"id_{key_type}.pub"

        return private_path, public_path


class StandardDirectoryManager(IDirectoryManager):
    """Standard implementation of directory management"""

    def __init__(self):
        self.created_directories: list[Path] = []

    def ensure_directory_exists(self, directory: Path) -> FileOperationResult:
        """Ensure directory exists, create if necessary"""

        try:
            # Check if directory already exists
            if directory.exists():
                if directory.is_dir():
                    # Validate existing directory
                    return self.validate_directory(directory)
                else:
                    return FileOperationResult(
                        success=False,
                        error_message=f"Path exists but is not a directory: {directory}"
                    )

            # Create directory with parents
            directory.mkdir(parents=True, exist_ok=True)
            self.created_directories.append(directory)

            # Set appropriate permissions (755 for directories)
            directory.chmod(0o755)

            # Validate created directory
            return self.validate_directory(directory)

        except PermissionError:
            return FileOperationResult(
                success=False,
                error_message=f"Permission denied creating directory: {directory}"
            )
        except OSError as e:
            return FileOperationResult(
                success=False,
                error_message=f"OS error creating directory {directory}: {str(e)}"
            )

    def validate_directory(self, directory: Path) -> FileOperationResult:
        """Validate directory is accessible and writable"""

        try:
            # Check if directory exists and is actually a directory
            if not directory.exists():
                return FileOperationResult(
                    success=False,
                    error_message=f"Directory does not exist: {directory}"
                )

            if not directory.is_dir():
                return FileOperationResult(
                    success=False,
                    error_message=f"Path is not a directory: {directory}"
                )

            # Check if directory is readable
            if not os.access(directory, os.R_OK):
                return FileOperationResult(
                    success=False,
                    error_message=f"Directory is not readable: {directory}"
                )

            # Check if directory is writable
            if not os.access(directory, os.W_OK):
                return FileOperationResult(
                    success=False,
                    error_message=f"Directory is not writable: {directory}"
                )

            # Check if directory is executable (can traverse)
            if not os.access(directory, os.X_OK):
                return FileOperationResult(
                    success=False,
                    error_message=f"Directory is not traversable: {directory}"
                )

            return FileOperationResult(success=True)

        except OSError as e:
            return FileOperationResult(
                success=False,
                error_message=f"Error validating directory {directory}: {str(e)}"
            )


class StandardFilePathValidator(IFilePathValidator):
    """Standard implementation of file path validation"""

    # Forbidden characters in filenames
    FORBIDDEN_CHARS = '<>:"|?*'
    MAX_FILENAME_LENGTH = 255

    def validate_filename(self, filename: str) -> FileOperationResult:
        """Validate filename is safe and allowed"""

        if not filename:
            return FileOperationResult(
                success=False,
                error_message="Filename cannot be empty"
            )

        # Extract just the filename part (no directory components)
        filename_only = Path(filename).name

        # Check length
        if len(filename) > self.MAX_FILENAME_LENGTH:
            return FileOperationResult(
                success=False,
                error_message=f"Filename too long (max {self.MAX_FILENAME_LENGTH} characters)"
            )

        # Check for forbidden characters (only in filename part, not path)
        for char in self.FORBIDDEN_CHARS:
            if char in filename_only:
                return FileOperationResult(
                    success=False,
                    error_message=f"Filename contains forbidden character: '{char}'"
                )

        # Check for reserved names (Windows)
        reserved_names = {
            'CON', 'PRN', 'AUX', 'NUL',
            'COM1', 'COM2', 'COM3', 'COM4', 'COM5', 'COM6', 'COM7', 'COM8', 'COM9',
            'LPT1', 'LPT2', 'LPT3', 'LPT4', 'LPT5', 'LPT6', 'LPT7', 'LPT8', 'LPT9'
        }

        name_without_ext = filename_only.split('.')[0].upper()
        if name_without_ext in reserved_names:
            return FileOperationResult(
                success=False,
                error_message=f"Filename is reserved: {name_without_ext}"
            )

        # Check for path traversal attempts (only in filename part)
        if '..' in filename_only:
            return FileOperationResult(
                success=False,
                error_message="Filename contains path traversal characters"
            )

        return FileOperationResult(success=True)

    def validate_path_security(self, path: Path) -> FileOperationResult:
        """Validate path for security concerns"""

        try:
            # Resolve the path to check for symbolic links and traversal
            resolved_path = path.resolve()

            # Check if path tries to escape current working directory (if not absolute)
            if not path.is_absolute():
                cwd = Path.cwd().resolve()
                try:
                    resolved_path.relative_to(cwd)
                except ValueError:
                    return FileOperationResult(
                        success=False,
                        error_message="Path attempts to escape working directory"
                    )

            # Check for suspicious locations (system directories)
            suspicious_patterns = [
                '/etc/', '/bin/', '/sbin/', '/usr/bin/', '/usr/sbin/',
                '/System/', '/Library/', '/Windows/', 'C:\\Windows\\'
            ]

            path_str = str(resolved_path)
            for pattern in suspicious_patterns:
                if pattern.lower() in path_str.lower():
                    return FileOperationResult(
                        success=False,
                        error_message=f"Path contains suspicious system directory: {pattern}"
                    )

            return FileOperationResult(success=True)

        except (OSError, ValueError) as e:
            return FileOperationResult(
                success=False,
                error_message=f"Path security validation error: {str(e)}"
            )


class SecureFileOperations:
    """Handles secure file operations for SSH keys"""

    PRIVATE_KEY_PERMISSIONS = 0o600  # rw-------
    PUBLIC_KEY_PERMISSIONS = 0o644   # rw-r--r--

    @staticmethod
    def write_private_key(content: str, filepath: Path) -> FileOperationResult:
        """Write private key with secure permissions"""
        try:
            # Ensure parent directory exists
            filepath.parent.mkdir(parents=True, exist_ok=True)

            # Create file with restricted permissions
            with open(filepath, 'w') as f:
                f.write(content)

            # Set secure permissions
            filepath.chmod(SecureFileOperations.PRIVATE_KEY_PERMISSIONS)

            return FileOperationResult(
                success=True,
                private_key_path=filepath
            )

        except (OSError, IOError) as e:
            return FileOperationResult(
                success=False,
                error_message=f"Failed to write private key: {str(e)}"
            )

    @staticmethod
    def write_public_key(content: str, filepath: Path) -> FileOperationResult:
        """Write public key with appropriate permissions"""
        try:
            # Ensure parent directory exists
            filepath.parent.mkdir(parents=True, exist_ok=True)

            # Create file with standard permissions
            with open(filepath, 'w') as f:
                f.write(content + '\n')

            # Set appropriate permissions
            filepath.chmod(SecureFileOperations.PUBLIC_KEY_PERMISSIONS)

            return FileOperationResult(
                success=True,
                public_key_path=filepath
            )

        except (OSError, IOError) as e:
            return FileOperationResult(
                success=False,
                error_message=f"Failed to write public key: {str(e)}"
            )


class FileManagementService:
    """High-level service for managing SSH key file operations"""

    def __init__(
        self,
        path_resolver: IPathResolver = None,
        secure_ops: SecureFileOperations = None
    ):
        self.path_resolver = path_resolver or StandardPathResolver()
        self.secure_ops = secure_ops or SecureFileOperations()

    def save_key_pair(
        self,
        private_key_content: str,
        public_key_content: str,
        filename: Optional[str] = None,
        directory: Optional[str] = None,
        key_type: str = "ed25519"
    ) -> FileOperationResult:
        """Save SSH key pair with comprehensive validation and error handling"""

        try:
            # Resolve file paths
            private_path, public_path = self.path_resolver.resolve_paths(
                filename, directory, key_type
            )

            # Write private key
            private_result = self.secure_ops.write_private_key(
                private_key_content, private_path
            )
            if not private_result.success:
                return private_result

            # Write public key
            public_result = self.secure_ops.write_public_key(
                public_key_content, public_path
            )
            if not public_result.success:
                return public_result

            return FileOperationResult(
                success=True,
                private_key_path=private_path,
                public_key_path=public_path
            )

        except Exception as e:
            return FileOperationResult(
                success=False,
                error_message=f"Unexpected error saving key pair: {str(e)}"
            )