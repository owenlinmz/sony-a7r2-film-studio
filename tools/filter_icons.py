# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
# Original badge artwork and slot-assignment logic only; the pinned base APK and
# the upstream Ricoh hook retain their own rights. See LICENSING.md and NOTICE.
"""Give every preset its own menu badge without adding Android resource IDs.

The base APK is decoded with `apktool -r`, so `resources.arsc` stays binary and
cannot discover newly named drawables. Instead each preset takes over one of the
base APK's own unused picture-effect icon slots: the PNG behind that resource is
rewritten in place, and the menu item's `IconRes` / `SelectedIconRes` are pointed
at it. No resource name or ID is created, so nothing in the table changes.

Slot choice is fixed per preset, not positional, so menu order cannot reshuffle
the artwork. The thirteen effect-icon slots and the illustration submenu slots
are the ones the upstream 0.3.0 build uses on this same pinned APK; anything
beyond them is a candidate that must exist and must be unreferenced, and the
build stops with an inventory rather than quietly reusing a shared icon.
"""
import hashlib
import json
from pathlib import Path
import struct
import xml.etree.ElementTree as ET
import zlib


WIDTH, HEIGHT = 70, 60
PNG_SIGNATURE = b'\x89PNG\r\n\x1a\n'
MENU_PREFIX = 'p_16_dd_parts_pe_menu_icon_normal_'
ILLUST_PREFIX = 'p_16_dd_parts_specialscreen_icon_pictureeffect_illust_'

# preset id -> (two large letters, family letter, accent RGB, resource slot).
# The letters stay legible without relying on colour, and the accent only
# separates families at a glance; it is not a claim about the rendered look.
BADGES = {
    'pop-color':      ('PV', 'F', (89, 182, 140), MENU_PREFIX + 'pop_color'),
    'fuji-velvia':    ('VV', 'F', (233, 133, 69), MENU_PREFIX + 'hdr'),
    'fuji-astia':     ('AS', 'F', (220, 158, 167), MENU_PREFIX + 'soft_focus'),
    'fuji-chrome':    ('CC', 'F', (112, 165, 183), MENU_PREFIX + 'retro'),
    'fuji-reala':     ('RA', 'F', (158, 185, 117), MENU_PREFIX + 'miniature_plus'),
    'fuji-proneg':    ('PN', 'F', (210, 175, 138), MENU_PREFIX + 'soft_high_key_plus'),
    'fuji-negative':  ('CN', 'F', (197, 149, 90), MENU_PREFIX + 'toycamera_plus'),
    'fuji-eterna':    ('ET', 'F', (146, 165, 146), MENU_PREFIX + 'part_color_plus'),
    'fuji-bleach':    ('EB', 'F', (168, 174, 177), MENU_PREFIX + 'posterization'),
    'fuji-acros':     ('AC', 'F', (228, 228, 228), MENU_PREFIX + 'rich_tone_mono'),
    'ricoh-positive': ('RP', 'R', (120, 188, 207), MENU_PREFIX + 'watercolor'),
    'ricoh-negative': ('RN', 'R', (218, 179, 116), MENU_PREFIX + 'illustration'),
    'ricoh-hcbw':     ('HC', 'R', (250, 250, 250), MENU_PREFIX + 'high_contrast_mono'),
    'ricoh-daido':    ('MD', 'R', (174, 174, 174), ILLUST_PREFIX + 'high_normal'),
    'ricoh-cross':    ('XP', 'R', (170, 176, 235), ILLUST_PREFIX + 'low_normal'),
    # The two Leica looks are this fork's own presets, so they need two slots
    # the upstream build never used. The illustration artwork ships only three
    # levels (high/low/mid) and the two Ricoh looks above already took high and
    # low, so mid is the only level left; its _selected variant is a separate
    # drawable and serves as the second slot. Both are confirmed present on the
    # pinned base APK and are referenced by nothing outside the filter menu.
    'leica-classic':  ('LC', 'L', (198, 84, 76), ILLUST_PREFIX + 'mid_normal'),
    'leica-natural':  ('LN', 'L', (176, 138, 196), ILLUST_PREFIX + 'mid_selected'),
}
# Only names that exist on the pinned base APK belong here: an illustration
# level this APK never shipped used to sit first and made every build stop.
LEICA_FALLBACKS = (
    ILLUST_PREFIX + 'mid_selected',
    ILLUST_PREFIX + 'mid_normal',
    ILLUST_PREFIX + 'high_selected',
    ILLUST_PREFIX + 'low_selected',
)
LEICA_PRESETS = ('leica-classic', 'leica-natural')

# Original 5x7 glyphs. Only the letters these badges need are defined.
FONT = {
    'A': ('01110', '10001', '10001', '11111', '10001', '10001', '10001'),
    'B': ('11110', '10001', '10001', '11110', '10001', '10001', '11110'),
    'C': ('01111', '10000', '10000', '10000', '10000', '10000', '01111'),
    'D': ('11110', '10001', '10001', '10001', '10001', '10001', '11110'),
    'E': ('11111', '10000', '10000', '11110', '10000', '10000', '11111'),
    'F': ('11111', '10000', '10000', '11110', '10000', '10000', '10000'),
    'H': ('10001', '10001', '10001', '11111', '10001', '10001', '10001'),
    'L': ('10000', '10000', '10000', '10000', '10000', '10000', '11111'),
    'M': ('10001', '11011', '10101', '10101', '10001', '10001', '10001'),
    'N': ('10001', '11001', '11001', '10101', '10011', '10011', '10001'),
    'P': ('11110', '10001', '10001', '11110', '10000', '10000', '10000'),
    'R': ('11110', '10001', '10001', '11110', '10100', '10010', '10001'),
    'S': ('01111', '10000', '10000', '01110', '00001', '00001', '11110'),
    'T': ('11111', '00100', '00100', '00100', '00100', '00100', '00100'),
    'V': ('10001', '10001', '10001', '10001', '10001', '01010', '00100'),
    'X': ('10001', '10001', '01010', '00100', '01010', '10001', '10001'),
}


def _rectangle(pixels, width, x, y, w, h, color):
    rgba = bytes((*color, 255)) if len(color) == 3 else bytes(color)
    for row in range(y, y + h):
        start = (row * width + x) * 4
        pixels[start:start + w * 4] = rgba * w


def _letters(pixels, text, x, y, scale, color):
    for index, letter in enumerate(text):
        for row, bits in enumerate(FONT[letter]):
            for col, bit in enumerate(bits):
                if bit == '1':
                    _rectangle(pixels, WIDTH, x + (index * 6 + col) * scale,
                               y + row * scale, scale, scale, color)


def badge_pixels(preset_id, slot=None):
    """Return a 70x60 RGBA badge with a transparent margin for menu selection."""
    label, family, accent, _ = BADGES[preset_id]
    pixels = bytearray(WIDTH * HEIGHT * 4)
    _rectangle(pixels, WIDTH, 3, 5, 64, 50, accent)
    _rectangle(pixels, WIDTH, 5, 7, 60, 46, (17, 21, 24))
    _rectangle(pixels, WIDTH, 5, 7, 60, 9, accent)
    _letters(pixels, family, 9, 8, 1, (17, 21, 24))
    for x in (22, 32, 42, 52):
        _rectangle(pixels, WIDTH, x, 10, 5, 3, (17, 21, 24))
    _letters(pixels, label, 18, 21, 3, (247, 247, 242))
    for x in (12, 22, 32, 42, 52):
        _rectangle(pixels, WIDTH, x, 47, 5, 3, accent)
    return pixels


def encode_png(width, height, rgba):
    """Minimal standards-compliant, non-interlaced RGBA PNG using stdlib only."""
    if len(rgba) != width * height * 4:
        raise ValueError('Wrong RGBA buffer length')

    def chunk(kind, data):
        return (struct.pack('>I', len(data)) + kind + data
                + struct.pack('>I', zlib.crc32(kind + data) & 0xffffffff))

    scanlines = b''.join(b'\0' + rgba[y * width * 4:(y + 1) * width * 4]
                        for y in range(height))
    return (PNG_SIGNATURE
            + chunk(b'IHDR', struct.pack('>IIBBBBB', width, height, 8, 6, 0, 0, 0))
            + chunk(b'IDAT', zlib.compress(scanlines, 9))
            + chunk(b'IEND', b''))


def badge_png(preset_id):
    return encode_png(WIDTH, HEIGHT, badge_pixels(preset_id))


def slot_files(base, slot):
    """Every PNG the base APK ships for one drawable name, across qualifiers."""
    return sorted((Path(base) / 'res').glob('drawable*/' + slot + '.png'))


def inventory(base):
    """Resource slots that a badge could take over, for the abort message."""
    res = Path(base) / 'res'
    found = set()
    for folder in res.glob('drawable*'):
        for path in folder.glob('p_16_dd_parts_*.png'):
            found.add(path.stem)
    return sorted(found)


def assign_slots(base, profiles):
    """preset id -> resource slot, or stop before building a shared icon.

    Slot names in BADGES are fixed per preset, so the mapping is reproducible.
    A name that this base APK does not ship is fatal: falling back silently is
    what produced the shared thumbnails this change exists to remove.
    """
    base = Path(base)
    ids = [p['id'] for p in profiles]
    if not ids or len(set(ids)) != len(ids):
        raise ValueError('Expected unique preset IDs')
    missing = sorted(set(ids) - set(BADGES))
    if missing:
        raise SystemExit('No badge artwork for: ' + ', '.join(missing))
    spare = [s for s in LEICA_FALLBACKS if s not in {BADGES[i][3] for i in ids}]
    slots, used = {}, set()
    for preset_id in ids:
        slot = BADGES[preset_id][3]
        if not slot_files(base, slot):
            if preset_id not in LEICA_PRESETS:
                raise SystemExit('Base APK has no PNG for icon slot: ' + slot)
            slot = next((s for s in spare if slot_files(base, s)), None)
            if slot is None:
                raise SystemExit(
                    f'{len(ids)} presets need {len(ids)} icon slots, but the base APK '
                    'has no free slot left for ' + preset_id + '.\n'
                    'Available p_16_dd_parts_* slots:\n  '
                    + '\n  '.join(inventory(base)) + '\n'
                    'Add a candidate name to LEICA_FALLBACKS in tools/filter_icons.py.')
            spare.remove(slot)
        if slot in used:
            raise ValueError('Icon slot assigned twice: ' + slot)
        used.add(slot)
        slots[preset_id] = slot
    return slots


def _menu(base, profiles, slots):
    ids = [profile['id'] for profile in profiles]
    path = Path(base) / 'assets/MenuData.xml'
    tree = ET.parse(path)
    parents = [node for node in tree.iter() if node.get('ItemId') == 'ApplicationTop']
    if len(parents) != 1:
        raise ValueError('Expected exactly one filter menu')
    children = list(parents[0])
    if (len(children) != len(ids)
            or {node.get('ItemId') for node in children} != set(ids)):
        raise ValueError('Run patch_menu before patch_icons')
    items = {node.get('ItemId'): node for node in children}
    owned = {slots[preset_id] for preset_id in items}
    preset_nodes = set(items.values())
    for node in tree.iter():
        if node in preset_nodes:
            continue
        if any(any(slot in value for slot in owned) for value in node.attrib.values()):
            raise ValueError('Filter icon resource is still used by another menu item: '
                             + node.get('ItemId', '?'))
    return path, tree, items


def patch_icons(base, profiles, slots):
    """Write one badge per preset and point its menu item at it.

    `OptionStr` is left alone on purpose: this fork already renders a live
    preview from the transparent menu layout, and clearing the attribute here
    would change that path rather than the icon.
    """
    base = Path(base)
    path, tree, items = _menu(base, profiles, slots)
    planned, manifest = [], []
    for profile in profiles:
        preset_id = profile['id']
        slot = slots[preset_id]
        files = slot_files(base, slot)
        if not files or not all(f.read_bytes().startswith(PNG_SIGNATURE) for f in files):
            raise ValueError('Missing original PNG resource slot: ' + slot)
        data = badge_png(preset_id)
        planned.extend((file, data) for file in files)
        label, family, _, _ = BADGES[preset_id]
        items[preset_id].attrib.update(IconRes='drawable/' + slot,
                                       SelectedIconRes='drawable/' + slot)
        manifest.append(dict(id=preset_id, label=label, family=family,
                             resource='drawable/' + slot,
                             files=[f.relative_to(base).as_posix() for f in files],
                             sha256=hashlib.sha256(data).hexdigest()))
    for file, data in planned:
        file.write_bytes(data)
    tree.write(path, encoding='utf-8', xml_declaration=True)
    return dict(size=[WIDTH, HEIGHT], kind='preset identification badges',
                slots=len(set(slots.values())), presets=manifest)


def verify_icons(base, profiles, slots):
    """Check the written menu links and PNG bytes, after patching or decoding."""
    base = Path(base)
    _, _, items = _menu(base, profiles, slots)
    for preset_id, item in items.items():
        ref = 'drawable/' + slots[preset_id]
        if item.get('IconRes') != ref or item.get('SelectedIconRes') != ref:
            raise ValueError('Wrong badge resource: ' + preset_id + ' -> ' + ref)
        files = slot_files(base, slots[preset_id])
        if not files or not all(f.read_bytes() == badge_png(preset_id) for f in files):
            raise ValueError('Missing or changed badge PNG: ' + preset_id)
    if len(set(slots.values())) != len(profiles):
        raise ValueError('Presets share an icon slot: ' + str(sorted(slots.items())))
    return len(items)


def contact_sheet(path, ids=None):
    """Write a local design-review sheet; not packaged with the camera app."""
    ids = list(ids or BADGES)
    width = 80 * 5 + 10
    height = 70 * ((len(ids) + 4) // 5) + 10
    pixels = bytearray(bytes((35, 39, 43, 255)) * width * height)
    for index, preset_id in enumerate(ids):
        badge = badge_pixels(preset_id)
        left, top = (index % 5) * 80 + 5, (index // 5) * 70 + 5
        for y in range(HEIGHT):
            for x in range(WIDTH):
                src = (y * WIDTH + x) * 4
                if badge[src + 3]:
                    dest = ((top + y) * width + left + x) * 4
                    pixels[dest:dest + 4] = badge[src:src + 4]
    Path(path).write_bytes(encode_png(width, height, pixels))


if __name__ == '__main__':
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--sheet', type=Path, required=True)
    parser.add_argument('--json', type=Path,
                        help='Write the badge manifest as JSON as well')
    args = parser.parse_args()
    contact_sheet(args.sheet)
    if args.json:
        args.json.write_text(json.dumps(dict(
            size=[WIDTH, HEIGHT], kind='preset identification badges',
            presets=[dict(id=p, label=v[0], family=v[1], resource='drawable/' + v[3],
                          sha256=hashlib.sha256(badge_png(p)).hexdigest())
                     for p, v in BADGES.items()]), ensure_ascii=False, indent=2) + '\n',
            encoding='utf-8')
