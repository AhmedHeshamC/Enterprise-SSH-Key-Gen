from abc import ABC, abstractmethod
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Optional, Protocol

from ssh_key_generator import SSHKeyService, KeyConfig, KeyType, KeyGeneratorFactory
from file_management import FileManagementService


class OutputFormat(Enum):
    CONSOLE = "console"
    JSON = "json"


@dataclass
class CLIConfig:
    key_type: KeyType
    bits: Optional[int] = None
    filename: Optional[str] = None
    directory: Optional[str] = None
    comment: Optional[str] = None
    passphrase: Optional[str] = None
    pubkey_only: bool = False
    verbose: bool = False
    output_format: OutputFormat = OutputFormat.CONSOLE


class IOutputFormatter(Protocol):
    def format_output(self, key_pair: 'KeyPair', config: CLIConfig) -> str:
        ...


class ConsoleOutputFormatter:
    def format_output(self, key_pair, config: CLIConfig) -> str:
        output = ["\nPublic key:", key_pair.public_key]

        if config.verbose:
            output.append(f"\nFingerprint: {key_pair.fingerprint}")

        return '\n'.join(output)


class JSONOutputFormatter:
    def format_output(self, key_pair, config: CLIConfig) -> str:
        import json
        data = {
            "public_key": key_pair.public_key,
            "fingerprint": key_pair.fingerprint,
            "key_type": config.key_type.value,
            "bits": config.bits
        }

        if not config.pubkey_only:
            data["private_key_saved"] = True

        return json.dumps(data, indent=2)


class CLIArgumentParser:
    def __init__(self):
        self.parser = self._create_parser()

    def _create_parser(self):
        import argparse
        parser = argparse.ArgumentParser(
            description="Generate SSH keys offline using OpenSSH format",
            formatter_class=argparse.RawDescriptionHelpFormatter,
            epilog="""
Examples:
  %(prog)s                          # Generate Ed25519 key pair
  %(prog)s -t rsa -b 4096           # Generate 4096-bit RSA key pair
  %(prog)s -t ecdsa -b 256          # Generate 256-bit ECDSA key pair
  %(prog)s -f ~/.ssh/id_mykey       # Generate key with custom filename
  %(prog)s -C "user@example.com"    # Generate key with comment
            """
        )

        self._add_arguments(parser)
        return parser

    def _add_arguments(self, parser):
        parser.add_argument(
            "-t", "--type",
            choices=["rsa", "ed25519", "ecdsa"],
            default="ed25519",
            help="Key type (default: ed25519)"
        )

        parser.add_argument(
            "-b", "--bits",
            type=int,
            help="Number of bits in the key (RSA: 2048, 3072, 4096; ECDSA: 256, 384, 521)"
        )

        parser.add_argument(
            "-f", "--filename",
            help="Output filename (default: id_<type> in output directory)"
        )

        parser.add_argument(
            "-d", "--directory",
            help="Output directory (default: current directory)"
        )

        parser.add_argument(
            "-C", "--comment",
            help="Key comment (default: user@hostname)"
        )

        parser.add_argument(
            "-N", "--passphrase",
            help="Encrypt the private key with passphrase"
        )

        parser.add_argument(
            "--pubkey-only",
            action="store_true",
            help="Output only the public key"
        )

        parser.add_argument(
            "-v", "--verbose",
            action="store_true",
            help="Verbose output"
        )

        parser.add_argument(
            "--format",
            choices=["console", "json"],
            default="console",
            help="Output format (default: console)"
        )

    def parse_args(self, args=None):
        return self.parser.parse_args(args)


class CLIConfigBuilder:
    @staticmethod
    def build_from_args(args) -> CLIConfig:
        return CLIConfig(
            key_type=KeyType(args.type),
            bits=args.bits,
            filename=args.filename,
            directory=args.directory,
            comment=args.comment,
            passphrase=args.passphrase,
            pubkey_only=args.pubkey_only,
            verbose=args.verbose,
            output_format=OutputFormat(args.format)
        )

    @staticmethod
    def apply_defaults(config: CLIConfig) -> CLIConfig:
        if config.bits is None:
            spec = KeyGeneratorFactory.get_specification(config.key_type)
            config.bits = spec.default_bits
        return config




class CLIOutputHandler:
    def __init__(self, formatter: IOutputFormatter = None):
        self.formatter = formatter or ConsoleOutputFormatter()

    def handle_output(self, key_pair, config: CLIConfig, private_file: Path = None, pub_file: Path = None):
        if config.verbose:
            print(f"Generating {config.key_type.value.upper()} key pair with {config.bits} bits...")

        if not config.pubkey_only and private_file:
            print(f"Private key saved to: {private_file}")

        if pub_file:
            print(f"Public key saved to: {pub_file}")

        output = self.formatter.format_output(key_pair, config)
        print(output)


class SSHKeyCLI:
    def __init__(
        self,
        service: SSHKeyService = None,
        output_handler: CLIOutputHandler = None,
        file_service: FileManagementService = None
    ):
        self.service = service or SSHKeyService()
        self.output_handler = output_handler or CLIOutputHandler()
        self.file_service = file_service or FileManagementService()

    def run(self, args=None):
        try:
            config = self._parse_and_configure(args)
            key_pair = self.service.generate_key_pair(config)
            self._save_keys(key_pair, config)
            self._handle_output(key_pair, config)

        except Exception as e:
            self._handle_error(e)

    def _parse_and_configure(self, args) -> CLIConfig:
        parser = CLIArgumentParser()
        parsed_args = parser.parse_args(args)

        config = CLIConfigBuilder.build_from_args(parsed_args)
        config = CLIConfigBuilder.apply_defaults(config)

        return config

    def _save_keys(self, key_pair, config: CLIConfig):
        """Save keys to files using the new file management service"""
        save_result = self.file_service.save_key_pair(
            private_key_content=key_pair.private_key,
            public_key_content=key_pair.public_key,
            filename=config.filename,
            directory=config.directory,
            key_type=config.key_type.value
        )

        if not save_result.success:
            raise Exception(f"Failed to save keys: {save_result.error_message}")

        # Store for output
        config._private_file = save_result.private_key_path if not config.pubkey_only else None
        config._pub_file = save_result.public_key_path

    def _handle_output(self, key_pair, config: CLIConfig):
        formatter = self._get_formatter(config.output_format)
        handler = CLIOutputHandler(formatter)

        handler.handle_output(
            key_pair,
            config,
            getattr(config, '_private_file', None),
            getattr(config, '_pub_file', None)
        )

    def _get_formatter(self, output_format: OutputFormat) -> IOutputFormatter:
        if output_format == OutputFormat.JSON:
            return JSONOutputFormatter()
        return ConsoleOutputFormatter()

    def _handle_error(self, error: Exception):
        import sys
        print(f"Error: {error}", file=sys.stderr)
        sys.exit(1)


def main():
    cli = SSHKeyCLI()
    cli.run()