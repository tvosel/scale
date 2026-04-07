import json
import os
import time
from typing import Any, Dict, Optional

class FileCache:
    """Simple persistent file cache using shelve with TTL support."""
    
    def __init__(self, cache_dir: str = '.cache', ttl: int = 3600):
        self.cache_dir = cache_dir
        self.ttl = ttl
        os.makedirs(cache_dir, exist_ok=True)
        self._cache_file = os.path.join(cache_dir, 'scale_cache.db')

    def get(self, key: str) -> Optional[Any]:
        """Retrieve cached value if not expired."""
        import shelve
        with shelve.open(self._cache_file) as cache:
            if key not in cache:
                return None
            data = cache[key]
            timestamp = data.get('timestamp')
            if time.time() - timestamp > self.ttl:
                del cache[key]
                return None
            return data['value']

    def set(self, key: str, value: Any) -> None:
        """Cache value with current timestamp."""
        import shelve
        with shelve.open(self._cache_file) as cache:
            cache[key] = {
                'value': value,
                'timestamp': time.time()
            }

    def delete(self, key: str) -> None:
        """Remove cached value."""
        import shelve
        with shelve.open(self._cache_file) as cache:
            cache.pop(key, None)

    def clear(self) -> None:
        """Clear all cached values."""
        import shelve
        with shelve.open(self._cache_file) as cache:
            cache.clear()


def cached_read_json(filepath: str, cache: FileCache = None) -> Dict:
    """Utility to read JSON files with automatic caching."""
    if cache is None:
        cache = FileCache()
    
    if filepath not in os.path.exists(filepath):
        raise FileNotFoundError(f"File not found: {filepath}")
    
    key = f"json:{filepath}"
    cached = cache.get(key)
    if cached is not None:
        print(f"Cache hit for {filepath}")
        return cached
    
    print(f"Cache miss, reading {filepath}")
    with open(filepath, 'r') as f:
        data = json.load(f)
    cache.set(key, data)
    return data

# Example usage
if __name__ == "__main__":
    cache = FileCache(ttl=10)  # 10 second TTL for demo
    
    # Create test file
    test_data = {"scale": "project", "version": "1.0"}
    with open("test.json", "w") as f:
        json.dump(test_data, f)
    
    # Test cache
    print(cached_read_json("test.json", cache))
    print(cached_read_json("test.json", cache))