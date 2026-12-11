"""Read text and common pixel bit streams from a bounded PNG payload."""

import struct
import zlib

PNG_MAGIC = b'\x89PNG\r\n\x1a\n'
MAX_PNG_PIXELS = 256 * 1024
MAX_PNG_CHUNKS = 4096
CHANNELS = {0: 'Y', 2: 'RGB', 4: 'YA', 6: 'RGBA'}


def inflate(data, limit):
    decoder = zlib.decompressobj()
    try:
        result = decoder.decompress(data, limit + 1)
    except zlib.error:
        return None
    if not decoder.eof or len(result) > limit:
        return None
    return result


def text_payload(kind, data, limit):
    keyword, separator, rest = data.partition(b'\0')
    if not separator or not 1 <= len(keyword) <= 79:
        return None
    if kind == b'tEXt':
        return rest if len(rest) <= limit else None
    if kind == b'zTXt':
        return inflate(rest[1:], limit) if rest.startswith(b'\0') else None
    if len(rest) < 2 or rest[0] not in (0, 1) or rest[1] != 0:
        return None
    fields = rest[2:].split(b'\0', 2)
    if len(fields) != 3:
        return None
    text = fields[2]
    if rest[0]:
        return inflate(text, limit)
    return text if len(text) <= limit else None


def paeth(left, above, corner):
    estimate = left + above - corner
    distances = abs(estimate - left), abs(estimate - above), abs(estimate - corner)
    return (left, above, corner)[distances.index(min(distances))]


def unfilter(raw, stride, channels):
    previous = bytearray(stride)
    pixels = bytearray()
    for offset in range(0, len(raw), stride + 1):
        method = raw[offset]
        row = bytearray(raw[offset + 1:offset + 1 + stride])
        if method > 4:
            return None
        if method:
            for index in range(stride):
                left = row[index - channels] if index >= channels else 0
                above = previous[index]
                if method == 1:
                    predictor = left
                elif method == 2:
                    predictor = above
                elif method == 3:
                    predictor = (left + above) // 2
                else:
                    corner = previous[index - channels] if index >= channels else 0
                    predictor = paeth(left, above, corner)
                row[index] = (row[index] + predictor) & 255
        pixels.extend(row)
        previous = row
    return pixels


def pack_bits(samples):
    output = bytearray()
    byte = 0
    for index, sample in enumerate(samples):
        byte = (byte << 1) | (sample & 1)
        if index % 8 == 7:
            output.append(byte)
            byte = 0
    return bytes(output)


def png_payloads(data, text_limit, coverage):
    """Yield metadata, trailing bytes, and common LSB streams in row order."""
    offset = len(PNG_MAGIC)
    header = None
    complete = False
    image_data = bytearray()
    for _ in range(MAX_PNG_CHUNKS):
        if offset + 12 > len(data):
            break
        size, kind = struct.unpack_from('>I4s', data, offset)
        end = offset + 12 + size
        if end > len(data):
            break
        content = memoryview(data)[offset + 8:end - 4]
        checksum = zlib.crc32(content, zlib.crc32(kind))
        if checksum != struct.unpack_from('>I', data, end - 4)[0]:
            coverage['png_skipped'].add('invalid chunk checksum')
            return
        if kind == b'IHDR' and size == 13:
            header = struct.unpack('>IIBBBBB', content)
        elif kind in (b'tEXt', b'zTXt', b'iTXt'):
            text = text_payload(kind, bytes(content), text_limit())
            if text is not None:
                coverage['png_text_chunks_scanned'] += 1
                yield f'PNG {kind.decode()} at byte {offset}', text
            else:
                coverage['png_skipped'].add('unreadable or oversized text chunk')
        elif kind == b'IDAT':
            image_data.extend(content)
        elif kind == b'IEND' and size == 0:
            complete = True
            if end < len(data) and len(data) - end <= text_limit():
                yield f'PNG trailer at byte {end}', data[end:]
            break
        offset = end
    else:
        coverage['png_skipped'].add('chunk count limit')
        return

    if header is None or not complete:
        coverage['png_skipped'].add('invalid or incomplete image')
        return
    width, height, depth, color, compression, filtering, interlace = header
    if depth != 8 or color not in CHANNELS or compression or filtering or interlace:
        coverage['png_skipped'].add('pixel layout unsupported')
        return
    if not width or not height or width * height > MAX_PNG_PIXELS:
        coverage['png_skipped'].add('pixel count limit')
        return
    channels = CHANNELS[color]
    stride = width * len(channels)
    expected = (stride + 1) * height
    raw = inflate(image_data, expected)
    pixels = unfilter(raw, stride, len(channels)) if raw is not None and len(raw) == expected else None
    if pixels is None:
        coverage['png_skipped'].add('unreadable pixel data')
        return
    streams = [(channel, pixels[index::len(channels)]) for index, channel in enumerate(channels)]
    if len(channels) > 1:
        streams.insert(0, (channels, pixels))
    if channels == 'RGBA':
        streams.append(('RGB', (sample for index, sample in enumerate(pixels) if index % 4 != 3)))
    for channel, samples in streams:
        coverage['png_pixel_streams_scanned'] += 1
        yield f'PNG {channel} LSB', pack_bits(samples)
