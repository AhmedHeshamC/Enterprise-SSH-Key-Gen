#!/usr/bin/env python3
import time
import statistics
import tracemalloc
import threading
from typing import List, Dict, Any, Callable
from dataclasses import dataclass
from pathlib import Path

from ssh_key_generator import SSHKeyService, KeyConfig, KeyType
from optimized_ssh_generator import OptimizedSSHService, OptimizedKeyConfig, OptimizedKeyType


@dataclass
class BenchmarkResult:
    operation: str
    execution_time: float
    memory_usage: float
    cpu_usage: float
    iterations: int
    avg_time: float
    min_time: float
    max_time: float
    std_dev: float


class MemoryProfiler:
    """Memory usage profiler for benchmarking"""

    def __init__(self):
        self._start_memory = 0
        self._peak_memory = 0

    def start(self):
        """Start memory profiling"""
        tracemalloc.start()
        self._start_memory = tracemalloc.get_traced_memory()[0]

    def stop(self) -> float:
        """Stop profiling and return memory usage in MB"""
        current, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        self._peak_memory = peak
        return (peak - self._start_memory) / 1024 / 1024  # Convert to MB


class CPUProfiler:
    """CPU usage profiler using threading"""

    def __init__(self):
        self._cpu_usage = 0.0
        self._monitoring = False
        self._monitor_thread = None

    def start(self):
        """Start CPU monitoring"""
        import psutil
        self._monitoring = True
        self._cpu_usage = 0.0
        self._monitor_thread = threading.Thread(target=self._monitor_cpu)
        self._monitor_thread.daemon = True
        self._monitor_thread.start()

    def stop(self) -> float:
        """Stop monitoring and return average CPU usage"""
        self._monitoring = False
        if self._monitor_thread:
            self._monitor_thread.join(timeout=1.0)
        return self._cpu_usage

    def _monitor_cpu(self):
        """Monitor CPU usage in background"""
        import psutil
        process = psutil.Process()
        samples = []

        while self._monitoring:
            try:
                cpu_percent = process.cpu_percent()
                samples.append(cpu_percent)
                time.sleep(0.1)
            except:
                break

        if samples:
            self._cpu_usage = statistics.mean(samples)


class PerformanceBenchmark:
    """Comprehensive performance benchmarking tool"""

    def __init__(self):
        self.memory_profiler = MemoryProfiler()
        self.cpu_profiler = CPUProfiler()

    def benchmark_original_vs_optimized(
        self,
        iterations: int = 100,
        key_types: List[str] = None
    ) -> Dict[str, List[BenchmarkResult]]:
        """Benchmark original vs optimized implementation"""

        if key_types is None:
            key_types = ["ed25519", "rsa", "ecdsa"]

        results = {}

        for key_type in key_types:
            print(f"\nBenchmarking {key_type.upper()} key generation...")

            # Benchmark original implementation
            original_results = self._benchmark_implementation(
                self._run_original_benchmark,
                key_type,
                iterations,
                "Original"
            )

            # Benchmark optimized implementation
            optimized_results = self._benchmark_implementation(
                self._run_optimized_benchmark,
                key_type,
                iterations,
                "Optimized"
            )

            results[key_type] = [original_results, optimized_results]

        return results

    def _benchmark_implementation(
        self,
        benchmark_func: Callable,
        key_type: str,
        iterations: int,
        implementation_name: str
    ) -> BenchmarkResult:
        """Benchmark a specific implementation"""

        times = []
        self.memory_profiler.start()
        self.cpu_profiler.start()

        try:
            for i in range(iterations):
                start_time = time.perf_counter()
                benchmark_func(key_type, i)
                end_time = time.perf_counter()
                times.append(end_time - start_time)

                if (i + 1) % 10 == 0:
                    print(f"  {implementation_name}: {i + 1}/{iterations} completed")

        finally:
            memory_usage = self.memory_profiler.stop()
            cpu_usage = self.cpu_profiler.stop()

        return BenchmarkResult(
            operation=f"{key_type}_key_generation",
            execution_time=sum(times),
            memory_usage=memory_usage,
            cpu_usage=cpu_usage,
            iterations=iterations,
            avg_time=statistics.mean(times),
            min_time=min(times),
            max_time=max(times),
            std_dev=statistics.stdev(times) if len(times) > 1 else 0.0
        )

    def _run_original_benchmark(self, key_type: str, iteration: int):
        """Run original implementation benchmark"""
        service = SSHKeyService()

        if key_type == "ed25519":
            config = KeyConfig(key_type=KeyType.ED25519, bits=256)
        elif key_type == "rsa":
            config = KeyConfig(key_type=KeyType.RSA, bits=2048)
        elif key_type == "ecdsa":
            config = KeyConfig(key_type=KeyType.ECDSA, bits=256)
        else:
            raise ValueError(f"Unsupported key type: {key_type}")

        key_pair = service.generate_key_pair(config)

        # Cleanup test files
        import tempfile
        with tempfile.TemporaryDirectory() as temp_dir:
            temp_path = Path(temp_dir) / f"test_key_{iteration}"
            service.save_key_pair(key_pair, temp_path)

    def _run_optimized_benchmark(self, key_type: str, iteration: int):
        """Run optimized implementation benchmark"""
        service = OptimizedSSHService()

        if key_type == "ed25519":
            config = OptimizedKeyConfig(key_type=OptimizedKeyType.ED25519, bits=256)
        elif key_type == "rsa":
            config = OptimizedKeyConfig(key_type=KeyType.RSA, bits=2048)
        elif key_type == "ecdsa":
            config = OptimizedKeyConfig(key_type=KeyType.ECDSA, bits=256)
        else:
            raise ValueError(f"Unsupported key type: {key_type}")

        key_pair = service.generate_key_pair(config)

        # Cleanup test files
        import tempfile
        with tempfile.TemporaryDirectory() as temp_dir:
            temp_path = Path(temp_dir) / f"test_key_{iteration}"
            service.save_key_pair(key_pair, temp_path)

    def benchmark_batch_processing(
        self,
        batch_sizes: List[int] = None,
        total_keys: int = 100
    ) -> Dict[int, BenchmarkResult]:
        """Benchmark batch processing performance"""

        if batch_sizes is None:
            batch_sizes = [1, 5, 10, 20, 50]

        results = {}

        for batch_size in batch_sizes:
            print(f"\nBenchmarking batch size: {batch_size}")

            configs = []
            for i in range(total_keys):
                config = OptimizedKeyConfig(
                    key_type=OptimizedKeyType.ED25519,
                    bits=256
                )
                configs.append(config)

            times = []
            self.memory_profiler.start()
            self.cpu_profiler.start()

            try:
                from optimized_ssh_generator import OptimizedBatchKeyGenerator
                batch_generator = OptimizedBatchKeyGenerator()

                start_time = time.perf_counter()
                batch_generator.generate_batch(configs, batch_size)
                end_time = time.perf_counter()

                execution_time = end_time - start_time
                times.append(execution_time)

                batch_generator.shutdown()

            finally:
                memory_usage = self.memory_profiler.stop()
                cpu_usage = self.cpu_profiler.stop()

            results[batch_size] = BenchmarkResult(
                operation=f"batch_processing_size_{batch_size}",
                execution_time=execution_time,
                memory_usage=memory_usage,
                cpu_usage=cpu_usage,
                iterations=total_keys // batch_size,
                avg_time=execution_time / (total_keys // batch_size),
                min_time=execution_time / (total_keys // batch_size),
                max_time=execution_time / (total_keys // batch_size),
                std_dev=0.0
            )

        return results

    def print_results(self, results: Dict[str, List[BenchmarkResult]]):
        """Print benchmark results in a formatted table"""
        print("\n" + "="*100)
        print("PERFORMANCE BENCHMARK RESULTS")
        print("="*100)

        for key_type, benchmark_results in results.items():
            print(f"\n{key_type.upper()} Key Generation:")
            print("-" * 80)

            for result in benchmark_results:
                implementation = "Original" if result == benchmark_results[0] else "Optimized"
                print(f"\n{implementation} Implementation:")
                print(f"  Total Time:     {result.execution_time:.4f}s")
                print(f"  Average Time:   {result.avg_time:.4f}s")
                print(f"  Min Time:       {result.min_time:.4f}s")
                print(f"  Max Time:       {result.max_time:.4f}s")
                print(f"  Std Dev:        {result.std_dev:.4f}s")
                print(f"  Memory Usage:   {result.memory_usage:.2f} MB")
                print(f"  CPU Usage:      {result.cpu_usage:.2f}%")

            # Calculate improvements
            if len(benchmark_results) == 2:
                original = benchmark_results[0]
                optimized = benchmark_results[1]

                time_improvement = ((original.avg_time - optimized.avg_time) / original.avg_time) * 100
                memory_improvement = ((original.memory_usage - optimized.memory_usage) / original.memory_usage) * 100 if original.memory_usage > 0 else 0

                print(f"\nPerformance Improvements:")
                print(f"  Time:           {time_improvement:.1f}% {'faster' if time_improvement > 0 else 'slower'}")
                print(f"  Memory:         {memory_improvement:.1f}% {'less' if memory_improvement > 0 else 'more'}")

    def print_batch_results(self, results: Dict[int, BenchmarkResult]):
        """Print batch processing results"""
        print("\n" + "="*100)
        print("BATCH PROCESSING BENCHMARK RESULTS")
        print("="*100)

        print(f"\n{'Batch Size':<12} {'Total Time':<12} {'Avg Time':<10} {'Memory':<10} {'CPU':<8}")
        print("-" * 60)

        for batch_size, result in results.items():
            print(f"{batch_size:<12} {result.execution_time:<12.4f} {result.avg_time:<10.4f} "
                  f"{result.memory_usage:<10.2f} {result.cpu_usage:<8.2f}")

        # Find optimal batch size
        optimal_size = min(results.keys(), key=lambda k: results[k].avg_time)
        print(f"\nOptimal batch size: {optimal_size} (avg time: {results[optimal_size].avg_time:.4f}s)")


def main():
    """Run comprehensive benchmarks"""
    benchmark = PerformanceBenchmark()

    print("Starting SSH Key Generation Performance Benchmark...")
    print("This may take several minutes to complete...")

    # Benchmark individual key generation
    results = benchmark.benchmark_original_vs_optimized(iterations=50)
    benchmark.print_results(results)

    # Benchmark batch processing
    print("\n\nStarting Batch Processing Benchmark...")
    batch_results = benchmark.benchmark_batch_processing(batch_sizes=[1, 5, 10, 20], total_keys=100)
    benchmark.print_batch_results(batch_results)

    # Print optimized service metrics
    print("\n" + "="*100)
    print("OPTIMIZED SERVICE METRICS")
    print("="*100)

    metrics = OptimizedSSHService.get_performance_metrics()
    print("\nCache Hit Rates:")
    for cache_type, hit_rate in metrics["cache_hit_rates"].items():
        print(f"  {cache_type}: {hit_rate:.2%}")

    print("\nOperation Performance:")
    for operation, perf_metrics in metrics["profiler_metrics"].items():
        print(f"  {operation}: {perf_metrics.execution_time:.4f}s")


if __name__ == "__main__":
    main()