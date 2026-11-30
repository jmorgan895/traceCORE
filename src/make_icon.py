# traceCORE icon: periodic-table style "Tc" tile with the version and ELEMENTAL ENTERPRISE under it.
#   out: pkg60/RAR60/build/traceCORE.ico (16-256), icon-tc-*.png, pkg60/RAR60/ui/img/tc-icon.png, host-native/traceCORE.icns
import os
from PIL import Image, ImageDraw, ImageFont
S = os.path.dirname(os.path.abspath(__file__))
FB = '/usr/share/fonts/truetype/google-fonts/Poppins-Bold.ttf'
FM = '/usr/share/fonts/truetype/google-fonts/Poppins-Medium.ttf'
VER = '7.5'

def tile(px, tagline=True):
    k = 4  # supersample
    n = px * k
    im = Image.new('RGBA', (n, n), (0, 0, 0, 0))
    d = ImageDraw.Draw(im)
    r = int(n * 0.16)
    d.rounded_rectangle([0, 0, n - 1, n - 1], radius=r, fill=(0, 0, 0, 255))
    inset = int(n * 0.075); w = max(k, int(n * 0.028))
    d.rounded_rectangle([inset, inset, n - 1 - inset, n - 1 - inset], radius=int(r * 0.62), outline=(255, 255, 255, 255), width=w)
    if px >= 32:
        f = ImageFont.truetype(FM, int(n * 0.105))
        d.text((int(n * 0.17), int(n * 0.14)), VER, font=f, fill=(255, 255, 255, 255))
    big = ImageFont.truetype(FB, int(n * (0.40 if tagline else 0.46)))
    tw = d.textlength('Tc', font=big)
    cy = n * (0.50 if tagline else 0.56)
    d.text(((n - tw) / 2, cy), 'Tc', font=big, fill=(255, 255, 255, 255), anchor='ls' if False else None)
    # place by bounding box so the glyphs sit where we want them
    bb = d.textbbox((0, 0), 'Tc', font=big)
    im2 = Image.new('RGBA', (n, n), (0, 0, 0, 0)); d2 = ImageDraw.Draw(im2)
    d2.rounded_rectangle([0, 0, n - 1, n - 1], radius=r, fill=(0, 0, 0, 255))
    d2.rounded_rectangle([inset, inset, n - 1 - inset, n - 1 - inset], radius=int(r * 0.62), outline=(255, 255, 255, 255), width=w)
    if px >= 32:
        d2.text((int(n * 0.17), int(n * 0.14)), VER, font=f, fill=(255, 255, 255, 255))
    gh = bb[3] - bb[1]
    top = n * (0.30 if tagline else 0.29)
    d2.text(((n - (bb[2] - bb[0])) / 2 - bb[0], top - bb[1]), 'Tc', font=big, fill=(255, 255, 255, 255))
    if tagline:
        # ELEMENTAL / ENTERPRISE on two letter-spaced lines under the Tc
        for i, word in enumerate(('ELEMENTAL', 'ENTERPRISE')):
            size = int(n * 0.062)
            ft = ImageFont.truetype(FM, size)
            sp = size * 0.18
            widths = [d2.textlength(ch, font=ft) for ch in word]
            total = sum(widths) + sp * (len(word) - 1)
            x = (n - total) / 2; y = top + gh + n * 0.075 + i * size * 1.18
            for ch, cw in zip(word, widths):
                d2.text((x, y), ch, font=ft, fill=(255, 255, 255, 255)); x += cw + sp
    return im2.resize((px, px), Image.LANCZOS)

big = tile(1024)
big.save(os.path.join(S, 'icon-tc-1024.png'))
tile(512).save(os.path.join(S, 'icon-tc-512.png'))
tile(256).save(os.path.join(S, 'icon-tc-256.png'))
ui = os.path.join(S, 'pkg60/RAR60/ui/img'); os.makedirs(ui, exist_ok=True)
tile(256).save(os.path.join(ui, 'tc-icon.png'))
# Windows icon: tagline from 64 px up (unreadable below that), plain Tc tile for 16-32 px
sizes = [16, 20, 24, 32, 40, 48, 64, 96, 128, 256]
imgs = [tile(s, tagline=(s >= 64)) for s in sizes]
imgs[-1].save(os.path.join(S, 'pkg60/RAR60/build/traceCORE.ico'), format='ICO', sizes=[(s, s) for s in sizes], append_images=imgs[:-1])
# macOS app icon (the Mac app bundles copy host-native/traceCORE.icns when it exists)
big.resize((512, 512), Image.LANCZOS).save(os.path.join(S, 'host-native', 'traceCORE.icns'), format='ICNS')
sheet = Image.new('RGBA', (sum(sizes) + 20 * len(sizes), 280), (235, 235, 240, 255))
x = 10
for s, im in zip(sizes, imgs):
    sheet.paste(im, (x, 140 - s // 2), im); x += s + 20
sheet.save(os.path.join(S, 'icon-preview.png'))
print('icon written')
