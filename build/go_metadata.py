"""Read modern inline Go build information without executing a target binary."""
def build_info(data):
    start = data.find(b'\xff Go buildinf:')
    if start < 0 or start + 32 > len(data) or not data[start+15] & 2:
        raise ValueError('Missing supported inline Go build information')
    pos = start + 32
    def string():
        nonlocal pos
        size = shift = 0
        for _ in range(10):
            if pos >= len(data): raise ValueError('Truncated Go build information')
            byte = data[pos]; pos += 1; size |= (byte & 127) << shift
            if byte < 128: break
            shift += 7
        else: raise ValueError('Invalid Go build-information length')
        if size > 1024**2 or pos + size > len(data): raise ValueError('Go build-information bound exceeded')
        value = data[pos:pos+size]; pos += size
        return value
    version, module = string().decode(), string()
    if len(module) < 32: raise ValueError('Missing Go module information')
    return version, [line.split('\t') for line in module[16:-16].decode().splitlines()]
