#!/usr/bin/env python3
import argparse
import sys
from pathlib import Path

from optimized_ssh_generator import OptimizedSSHService, OptimizedKeyConfig, OptimizedKeyType
from performance_benchmark import PerformanceBenchmark
import performance_optimizer


def create_performance_cli():
    """Create performance comparison CLI"""
    parser = argparse.ArgumentParser(
        description="SSH Key Generator Performance CLI",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s generate -t ed25519                    # Generate optimized Ed25519 key
  %(prog)s benchmark --iterations 100             # Run performance benchmarks
  %(prog)s batch --count 50 --batch-size 10      # Generate keys in batches
  %(prog)s compare --iterations 50                # Compare original vs optimized
        """
    )

    subparsers = parser.add_subparsers(dest='command', help='Available commands')

    # Generate command
    gen_parser = subparsers.add_parser('generate', help='Generate SSH keys with optimized performance')
    gen_parser.add_argument(
        "-t", "--type",
        choices=["rsa", "ed25519", "ecdsa"],
        default="ed25519",
        help="Key type (default: ed25519)"
    )
    gen_parser.add_argument(
        "-b", "--bits",
        type=int,
        help="Number of bits in the key"
    )
    gen_parser.add_argument(
        "-f", "--filename",
        help="Output filename"
    )
    gen_parser.add_argument(
        "-d", "--directory",
        help="Output directory"
    )
    gen_parser.add_argument(
        "-C", "--comment",
        help="Key comment"
    )
    gen_parser.add_argument(
        "-N", "--passphrase",
        help="Encrypt the private key with passphrase"
    )
    gen_parser.add_argument(
        "-v", "--verbose",
        action="store_true",
        help="Verbose output with performance metrics"
    )

    # Benchmark command
    bench_parser = subparsers.add_parser('benchmark', help='Run performance benchmarks')
    bench_parser.add_argument(
        "--iterations",
        type=int,
        default=100,
        help="Number of iterations for benchmarking (default: 100)"
    )
    bench_parser.add_argument(
        "--key-types",
        nargs="+",
        choices=["rsa", "ed25519", "ecdsa"],
        default=["ed25519"],
        help="Key types to benchmark (default: ed25519)"
    )

    # Batch command
    batch_parser = subparsers.add_parser('batch', help='Generate multiple keys in batches')
    batch_parser.add_argument(
        "--count",
        type=int,
        default=10,
        help="Number of keys to generate (default: 10)"
    )
    batch_parser.add_argument(
        "--batch-size",
        type=int,
        default=5,
        help="Batch size for parallel processing (default: 5)"
    )
    batch_parser.add_argument(
        "-t", "--type",
        choices=["rsa", "ed25519", "ecdsa"],
        default="ed25519",
        help="Key type (default: ed25519)"
    )
    batch_parser.add_argument(
        "--output-dir",
        default="generated_keys",
        help="Output directory for generated keys (default: generated_keys)"
    )

    # Compare command
    compare_parser = subparsers.add_parser('compare', help='Compare original vs optimized performance')
    compare_parser.add_argument(
        "--iterations",
        type=int,
        default=50,
        help="Number of iterations for comparison (default: 50)"
    )
    compare_parser.add_argument(
        "--key-types",
        nargs="+",
        choices=["rsa", "ed25519", "ecdsa"],
        default=["ed25519"],
        help="Key types to compare (default: ed25519)"
    )

    return parser


def handle_generate_command(args):
    """Handle key generation command"""
    service = OptimizedSSHService()

    # Map string to enum
    key_type_map = {
        "rsa": OptimizedKeyType.RSA,
        "ed25519": OptimizedKeyType.ED25519,
        "ecdsa": OptimizedKeyType.ECDSA
    }

    key_type = key_type_map[args.type]

    # Set default bits based on key type
    if args.bits is None:
        from optimized_ssh_generator import OptimizedKeyGeneratorFactory
        spec = OptimizedKeyGeneratorFactory.get_specification(key_type)
        args.bits = spec.default_bits

    config = OptimizedKeyConfig(
        key_type=key_type,
        bits=args.bits,
        comment=args.comment,
        passphrase=args.passphrase
    )

    try:
        if args.verbose:
            import time
            start_time = time.perf_counter()

        key_pair = service.generate_key_pair(config)

        if args.verbose:
            end_time = time.perf_counter()
            print(f"Key generation completed in {(end_time - start_time) * 1000:.2f}ms")

        # Save keys
        if args.filename:
            filename = Path(args.filename)
            # If directory is specified and filename is not absolute, combine them
            if args.directory and not filename.is_absolute():
                filename = Path(args.directory) / filename
        else:
            if args.directory:
                filename = Path(args.directory) / f"id_{args.type}"
            else:
                filename = Path(f"id_{args.type}")

        service.save_key_pair(key_pair, filename)

        print(f"\nPublic key:")
        print(key_pair.public_key)

        if args.verbose:
            print(f"\nFingerprint: {key_pair.fingerprint}")

            # Show performance metrics
            metrics = OptimizedSSHService.get_performance_metrics()
            print(f"\nCache hit rates:")
            for cache_type, hit_rate in metrics["cache_hit_rates"].items():
                print(f"  {cache_type}: {hit_rate:.2%}")

    except Exception as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(1)


def handle_benchmark_command(args):
    """Handle benchmark command"""
    benchmark = PerformanceBenchmark()

    print(f"Running performance benchmarks with {args.iterations} iterations...")
    print(f"Key types: {', '.join(args.key_types)}")

    results = benchmark.benchmark_original_vs_optimized(
        iterations=args.iterations,
        key_types=args.key_types
    )

    benchmark.print_results(results)


def handle_batch_command(args):
    """Handle batch generation command"""
    from optimized_ssh_generator import OptimizedBatchKeyGenerator

    # Create output directory
    output_dir = Path(args.output_dir)
    output_dir.mkdir(exist_ok=True)

    # Map string to enum
    key_type_map = {
        "rsa": OptimizedKeyType.RSA,
        "ed25519": OptimizedKeyType.ED25519,
        "ecdsa": OptimizedKeyType.ECDSA
    }

    key_type = key_type_map[args.type]

    # Create configurations
    configs = []
    for i in range(args.count):
        config = OptimizedKeyConfig(
            key_type=key_type,
            bits=2048 if args.type == "rsa" else 256,
            comment=f"batch_key_{i+1}"
        )
        configs.append(config)

    print(f"Generating {args.count} {args.type.upper()} keys in batches of {args.batch_size}...")

    batch_generator = OptimizedBatchKeyGenerator()

    try:
        import time
        start_time = time.perf_counter()

        key_pairs = batch_generator.generate_batch(configs, args.batch_size)

        end_time = time.perf_counter()
        total_time = end_time - start_time

        # Save keys
        service = OptimizedSSHService()
        for i, key_pair in enumerate(key_pairs):
            filename = output_dir / f"batch_key_{i+1:03d}"
            service.save_key_pair(key_pair, filename)

        print(f"\nBatch generation completed!")
        print(f"Total time: {total_time:.4f}s")
        print(f"Average time per key: {total_time / args.count:.4f}s")
        print(f"Keys saved to: {output_dir}")

    except Exception as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(1)

    finally:
        batch_generator.shutdown()


def handle_compare_command(args):
    """Handle comparison command"""
    benchmark = PerformanceBenchmark()

    print(f"Comparing original vs optimized implementations...")
    print(f"Iterations: {args.iterations}")
    print(f"Key types: {', '.join(args.key_types)}")

    results = benchmark.benchmark_original_vs_optimized(
        iterations=args.iterations,
        key_types=args.key_types
    )

    benchmark.print_results(results)


def main():
    """Main CLI entry point"""
    # Initialize backend pool
    from cryptography.hazmat.backends import default_backend
    from performance_optimizer import ObjectPool

    performance_optimizer.backend_pool = ObjectPool(
        factory=lambda: default_backend(),
        max_size=5
    )

    parser = create_performance_cli()
    args = parser.parse_args()

    if not args.command:
        parser.print_help()
        sys.exit(1)

    try:
        if args.command == 'generate':
            handle_generate_command(args)
        elif args.command == 'benchmark':
            handle_benchmark_command(args)
        elif args.command == 'batch':
            handle_batch_command(args)
        elif args.command == 'compare':
            handle_compare_command(args)
        else:
            parser.print_help()
            sys.exit(1)

    except KeyboardInterrupt:
        print("\nOperation cancelled by user.")
        sys.exit(1)
    except Exception as e:
        print(f"Unexpected error: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()