"""Draws PDF files and reports their text that cannot be seen. Started by document_scan.py in the scanner's environment.

A letter is seen if its place on the drawn page is not one flat color. So a scan with recognized text under the picture,
or white letters on a dark ground, are fine.
"""
import ctypes
import json
import os
from pathlib import Path
import sys

import pypdfium2 as pdfium
import pypdfium2.raw as raw

SCALE = 2  # pixels for each point
CONTRAST = 12  # of 255
SMALL = 1.5  # points: labels of a figure that was scaled down are often about 2
LETTERS = 8
OVERRUN = 80  # letters: a long line of code that runs over the edge of the page is nobody's trick
SHOWN = 4000  # characters for each document
REFUSED = ('subprocess.Popen', '_winapi.CreateProcess', 'socket.connect', 'socket.getaddrinfo', 'socket.sendto',
           'os.system', 'os.exec', 'os.posix_spawn', 'os.startfile')


def local_only(event, args):
    if event in REFUSED:
        raise PermissionError(event)


def scan(path):
    found = []
    document = pdfium.PdfDocument(path)
    try:
        for number in range(len(document)):
            page = document[number]
            for rule, text in hidden(page):
                found.append([rule, f'Страница {number + 1}: {text}'])
            page.close()
            if sum(len(text) for _, text in found) > SHOWN:
                break
    finally:
        document.close()
    return found


def hidden(page):
    text = page.get_textpage()
    try:
        count = text.count_chars()
        if count < LETTERS:
            return []
        shades = page.render(scale=SCALE, grayscale=True, may_draw_forms=False).to_numpy()
        shades = shades.reshape(shades.shape[0], shades.shape[1], -1)[:, :, 0]
        height, width = shades.shape
        ax, bx, cx, ay, by, cy = placement(page, width, height)
        left, right, bottom, top = (ctypes.c_double() for _ in range(4))
        found, rule, run = [], None, ''
        follows = beyond = False  # the end of a visible line that did not fit on the page
        for index in range(count):
            letter = chr(raw.FPDFText_GetUnicode(text, index))
            if not letter.isalnum():
                run += ' ' if letter.isspace() else letter
                follows = follows and letter not in '\r\n'
                continue
            reason = None
            if raw.FPDFText_GetCharBox(text, index, left, right, bottom, top) and right.value > left.value:
                x0, x1 = sorted((ax * left.value + bx * bottom.value + cx, ax * right.value + bx * top.value + cx))
                y0, y1 = sorted((ay * left.value + by * bottom.value + cy, ay * right.value + by * top.value + cy))
                if max(x1 - x0, y1 - y0) < SMALL * SCALE and tiny(text, index):
                    reason = 'DOC_TINY'
                elif x1 < 0 or y1 < 0 or x0 >= width or y0 >= height:
                    reason = 'DOC_OUTSIDE'
                else:
                    place = shades[max(int(y0) - 1, 0):int(y1) + 3, max(int(x0) - 1, 0):int(x1) + 3]
                    if place.size and int(place.max()) - int(place.min()) <= CONTRAST and meant(text, index, int(place[0, 0])):
                        reason = 'DOC_WHITE'
            if reason != rule:
                add(found, rule, run, beyond)
                rule, run, beyond = reason, '', follows
            follows = reason is None or follows
            run += letter
        add(found, rule, run, beyond)
        return found
    finally:
        text.close()


def placement(page, width, height):
    """The coefficients that turn a point of the page into pixels: rotated and cropped pages have their own."""
    def at(x, y):
        column, line = ctypes.c_int(), ctypes.c_int()
        raw.FPDF_PageToDevice(page, 0, 0, width * 100, height * 100, 0, x, y, column, line)
        return column.value / 100, line.value / 100
    zero, across, up = at(0, 0), at(1000, 0), at(0, 1000)
    return ((across[0] - zero[0]) / 1000, (up[0] - zero[0]) / 1000, zero[0],
            (across[1] - zero[1]) / 1000, (up[1] - zero[1]) / 1000, zero[1])


def tiny(text, index):
    box = raw.FS_RECTF()
    return bool(raw.FPDFText_GetLooseCharBox(text, index, box)) and 0 < max(
        abs(box.top - box.bottom), abs(box.right - box.left)) < SMALL


def add(found, rule, run, beyond):
    run = ' '.join(run.split())
    letters = sum(map(str.isalpha, run))
    if rule and letters >= LETTERS and not (rule == 'DOC_OUTSIDE' and beyond and letters <= OVERRUN):
        found.append((rule, run))


def meant(text, index, ground):
    """Whether the letter was made invisible. One with a font this computer lacks is not drawn either."""
    shape = raw.FPDFText_GetTextObject(text, index)
    if shape:
        if raw.FPDFTextObj_GetTextRenderMode(shape) in (raw.FPDF_TEXTRENDERMODE_INVISIBLE, raw.FPDF_TEXTRENDERMODE_CLIP):
            return True
        if raw.FPDFFont_GetIsEmbedded(raw.FPDFTextObj_GetFont(shape)) == 1:
            return True
    red, green, blue, alpha = (ctypes.c_uint() for _ in range(4))
    if not raw.FPDFText_GetFillColor(text, index, red, green, blue, alpha):
        return False
    shade = (299 * red.value + 587 * green.value + 114 * blue.value) // 1000
    return alpha.value < 26 or abs(shade - ground) <= 2 * CONTRAST


def main(folder, count, first):
    replies = os.fdopen(os.dup(1), 'w', encoding='ascii')
    os.dup2(2, 1)

    def reply(value):
        print(json.dumps(value), file=replies, flush=True)

    sys.addaudithook(local_only)
    reply({'ready': True})
    for number in range(first, count):
        try:
            reply({'hits': scan(Path(folder, str(number)))})
        except pdfium.PdfiumError:
            reply({'hits': []})  # damaged, or protected with a password
        except Exception as error:
            reply({'error': type(error).__name__})


if __name__ == '__main__':
    main(sys.argv[2], int(sys.argv[3]), int(sys.argv[4]))
