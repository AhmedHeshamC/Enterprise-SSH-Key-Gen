import time
import functools
import threading
import os
from typing import Dict, Any, Optional, Callable
from dataclasses import dataclass
from enum import Enum


class CacheStrategy(Enum):
    LRU = "lru"
    FIFO = "fifo"
    LFU = "lfu"


@dataclass
class PerformanceMetrics:
    execution_time: float
    memory_usage: float
    cpu_usage: float
    cache_hit_rate: float


class PerformanceProfiler:
    """Thread-safe performance profiler for measuring execution metrics"""

    def __init__(self):
        self._metrics: Dict[str, PerformanceMetrics] = {}
        self._lock = threading.RLock()

    def profile(self, operation_name: str):
        """Decorator to profile function performance"""
        def decorator(func: Callable):
            @functools.wraps(func)
            def wrapper(*args, **kwargs):
                start_time = time.perf_counter()
                try:
                    result = func(*args, **kwargs)
                    return result
                finally:
                    end_time = time.perf_counter()
                    execution_time = end_time - start_time

                    with self._lock:
                        self._metrics[operation_name] = PerformanceMetrics(
                            execution_time=execution_time,
                            memory_usage=0.0,  # Placeholder for memory measurement
                            cpu_usage=0.0,     # Placeholder for CPU measurement
                            cache_hit_rate=0.0
                        )
            return wrapper
        return decorator

    def get_metrics(self, operation_name: str) -> Optional[PerformanceMetrics]:
        with self._lock:
            return self._metrics.get(operation_name)

    def get_all_metrics(self) -> Dict[str, PerformanceMetrics]:
        with self._lock:
            return self._metrics.copy()


class ThreadSafeLRUCache:
    """Thread-safe LRU cache implementation optimized for performance"""

    def __init__(self, max_size: int = 128):
        self.max_size = max_size
        self.cache: Dict[str, Any] = {}
        self.access_order: Dict[str, float] = {}
        self._lock = threading.RLock()
        self._hits = 0
        self._misses = 0

    def get(self, key: str) -> Optional[Any]:
        with self._lock:
            if key in self.cache:
                self.access_order[key] = time.perf_counter()
                self._hits += 1
                return self.cache[key]
            self._misses += 1
            return None

    def put(self, key: str, value: Any) -> None:
        with self._lock:
            if key in self.cache:
                self.cache[key] = value
                self.access_order[key] = time.perf_counter()
                return

            if len(self.cache) >= self.max_size:
                self._evict_lru()

            self.cache[key] = value
            self.access_order[key] = time.perf_counter()

    def _evict_lru(self) -> None:
        """Evict least recently used item"""
        if not self.access_order:
            return

        lru_key = min(self.access_order.keys(), key=lambda k: self.access_order[k])
        del self.cache[lru_key]
        del self.access_order[lru_key]

    def get_hit_rate(self) -> float:
        with self._lock:
            total = self._hits + self._misses
            return self._hits / total if total > 0 else 0.0

    def clear(self) -> None:
        with self._lock:
            self.cache.clear()
            self.access_order.clear()
            self._hits = 0
            self._misses = 0


class ObjectPool:
    """Generic object pool for reusing expensive objects"""

    def __init__(self, factory: Callable[[], Any], max_size: int = 10):
        self.factory = factory
        self.max_size = max_size
        self._pool = []
        self._lock = threading.RLock()

    def acquire(self) -> Any:
        with self._lock:
            if self._pool:
                return self._pool.pop()
            return self.factory()

    def release(self, obj: Any) -> None:
        with self._lock:
            if len(self._pool) < self.max_size:
                self._pool.append(obj)


class MemoryEfficientBuffer:
    """Memory-efficient buffer for cryptographic operations"""

    def __init__(self, initial_size: int = 4096):
        self.buffer = bytearray(initial_size)
        self.size = 0
        self.capacity = initial_size

    def append(self, data: bytes) -> None:
        """Append data efficiently, resizing only when necessary"""
        data_len = len(data)

        if self.size + data_len > self.capacity:
            # Grow buffer by 50% or required size, whichever is larger
            new_capacity = max(self.capacity * 3 // 2, self.size + data_len)
            new_buffer = bytearray(new_capacity)
            new_buffer[:self.size] = self.buffer
            self.buffer = new_buffer
            self.capacity = new_capacity

        self.buffer[self.size:self.size + data_len] = data
        self.size += data_len

    def to_bytes(self) -> bytes:
        """Convert buffer to bytes"""
        return bytes(self.buffer[:self.size])

    def clear(self) -> None:
        """Clear buffer without deallocating memory"""
        self.size = 0


class BitManipulationOptimizer:
    """Optimized bit manipulation operations"""

    @staticmethod
    def is_power_of_two(n: int) -> bool:
        """Check if number is power of two using bit manipulation"""
        return n > 0 and (n & (n - 1)) == 0

    @staticmethod
    def next_power_of_two(n: int) -> int:
        """Find next power of two using bit manipulation"""
        if n <= 1:
            return 1

        n -= 1
        n |= n >> 1
        n |= n >> 2
        n |= n >> 4
        n |= n >> 8
        n |= n >> 16
        n |= n >> 32  # For 64-bit numbers
        return n + 1

    @staticmethod
    def count_set_bits(n: int) -> int:
        """Count set bits using Brian Kernighan's algorithm"""
        count = 0
        while n:
            n &= n - 1
            count += 1
        return count


class StringOptimizer:
    """Optimized string operations for key generation"""

    @staticmethod
    def fast_base64_encode(data: bytes) -> str:
        """Optimized base64 encoding using memoryviews"""
        import base64
        # Use memoryview to avoid copying
        mv = memoryview(data)
        return base64.b64encode(mv).decode('ascii')

    @staticmethod
    def efficient_string_join(parts: list[str]) -> str:
        """Efficient string joining using pre-calculated capacity"""
        if not parts:
            return ""

        if len(parts) == 1:
            return parts[0]

        # Calculate total length to avoid reallocations
        total_length = sum(len(part) for part in parts)
        result = [''] * len(parts)

        # Join in one operation
        return ' '.join(parts)


class ConcurrentBatchProcessor:
    """Concurrent batch processing for multiple key generation"""

    def __init__(self, max_workers: int = None):
        from concurrent.futures import ThreadPoolExecutor
        self.max_workers = max_workers or min(32, (os.cpu_count() or 1) + 4)
        self.executor = ThreadPoolExecutor(max_workers=self.max_workers)

    def process_batch(self, tasks: list[Callable], batch_size: int = 10) -> list[Any]:
        """Process tasks in batches for optimal performance"""
        results = []

        for i in range(0, len(tasks), batch_size):
            batch = tasks[i:i + batch_size]
            batch_results = list(self.executor.map(lambda task: task(), batch))
            results.extend(batch_results)

        return results

    def shutdown(self):
        """Shutdown the executor"""
        self.executor.shutdown(wait=True)


# Global performance profiler instance
profiler = PerformanceProfiler()

# Global caches for frequently accessed data
specification_cache = ThreadSafeLRUCache(max_size=16)
curve_cache = ThreadSafeLRUCache(max_size=8)
# backend_pool will be initialized after import
backend_pool = None