"""Record the step-by-step video of the Linux desktop: every page and every button, one chapter at a time.

    pixi run --locked python docs/media/walkthrough.py OUT [CHAPTER...] [--keep]
    pixi run --locked python docs/media/walkthrough.py OUT --join

Each chapter becomes OUT/<chapter>.mp4 and OUT/<chapter>.gif; --join makes OUT/walkthrough.mp4 of all of
them. As in record.py, everything on screen is the real release app driven by real input. It runs in a
private X display, D-Bus session and home directory, so neither the saved connections nor the desktop of
the person who records are touched. Buttons are found by their captions with Tesseract (Russian data in
TESSDATA_PREFIX). Pauses in which the script only looks for the next button are cut out; long waits play
faster and say so on screen.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import csv
from difflib import SequenceMatcher
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from types import SimpleNamespace

import mss
from PIL import Image, ImageOps
from Xlib import X, XK, Xcursorfont, display as xdisplay
from Xlib.ext import xtest

sys.path.insert(0, str(Path(__file__).parent))
import record                                                                    # noqa: E402
from walkthrough_chapters import CHAPTERS                                        # noqa: E402

SCREEN = record.SCREEN = (1920, 1080)
FPS = record.FPS = 30
STAGE = (0, 0, 1920, 960)       # the application; the caption bar takes the rest
SCALE = 1.5                     # Xft.dpi, so the interface is drawn large instead of being enlarged later
FAST = 8
FONT = 'Roboto'


# Letters that look the same: the reader writes a mixed word such as «MCP-сервер» with either.
ALIKE = str.maketrans('abcehkmoptxy', 'авсенкмортху')


def plain(text):
    return re.sub(r'[^0-9a-zа-я]+', '', text.lower().replace('ё', 'е')).translate(ALIKE)


def ass_time(seconds):
    centis = round(max(0, seconds) * 100)
    return f'{centis // 360000}:{centis // 6000 % 60:02}:{centis // 100 % 60:02}.{centis % 100:02}'


class Walk(record.Recorder):
    def __init__(self, work, number, chapter):
        self.work = self.files = work
        self.number, self.chapter = number, chapter
        self.release, self.app = record.RELEASE, record.APP
        self.env = dict(os.environ, LIBGL_ALWAYS_SOFTWARE='1')
        self.x = xdisplay.Display()                 # first: Xvfb forgets its settings when nobody is connected
        subprocess.run(['xrdb', '-merge'], input=f'Xft.dpi: {round(96 * SCALE)}\nXcursor.size: 40\n', text=True, check=True)
        font = self.x.open_font('cursor')
        arrow = font.create_glyph_cursor(font, Xcursorfont.left_ptr, Xcursorfont.left_ptr + 1,
                                         (0, 0, 0), (65535, 65535, 65535))
        self.x.screen().root.change_attributes(cursor=arrow, background_pixel=0xf3f6fa)
        self.x.screen().root.clear_area()
        self.keymap()
        self.extra, self.others = [], set()
        self.keep, self.clicks, self.steps, self.frames_drawn = [], [], [], []
        self.started, self.segments = time.monotonic(), []
        self.at = (1500, 500)
        if chapter.prepare:
            chapter.prepare(self)
        self.eyes = mss.MSS()                       # without the pointer, for reading the screen
        self.screen = mss.MSS(with_cursor=True)     # with it, for the video
        self.start_capture()
        self.desktop = subprocess.Popen(
            [record.BIN / 'agentproof-desktop'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            env=dict(self.env, LD_LIBRARY_PATH=os.environ['CONDA_PREFIX'] + '/lib'))
        self.main = self.place('AgentProof Endpoint Protection', STAGE)
        self.keyboard(self.main)
        xtest.fake_input(self.x, X.MotionNotify, x=self.at[0], y=self.at[1])
        self.x.sync()
        time.sleep(4)                               # the first scan of the device

    # --- what the viewer sees -------------------------------------------------

    def show(self, seconds, speed=1):
        """Keep the next SECONDS of the recording."""
        start = self.now()
        time.sleep(seconds)
        self.keep.append((start, self.now(), speed))

    def say(self, text, hold=None):
        """Caption TEXT and give the viewer the time to read it."""
        self.steps.append((self.now(), text))
        self.show(hold or max(2.4, len(text) / 17))

    def fast(self, predicate, timeout=180, what='condition'):
        """Wait for PREDICATE on screen; a long wait plays FAST times faster."""
        start = self.now()
        result = self.wait(predicate, timeout, what=what)
        end = self.now()
        if end - start > 4:
            self.keep.append((start, start + 1, 1))
            self.keep.append((start + 1, end, FAST))
        else:
            self.keep.append((start, end, 1))
        return result

    def move(self, x, y):
        start, (left, top) = self.now(), self.at
        steps = max(8, min(24, int(((x - left) ** 2 + (y - top) ** 2) ** 0.5 / 28)))
        for i in range(1, steps + 1):
            part = i / steps
            part = part * part * (3 - 2 * part)
            xtest.fake_input(self.x, X.MotionNotify, x=round(left + (x - left) * part), y=round(top + (y - top) * part))
            self.x.sync()
            time.sleep(1 / FPS)
        self.at = (x, y)
        time.sleep(0.25)
        self.keep.append((start, self.now(), 1))

    def tap(self, x, y, after=1.2):
        """Move to the screen point (x, y), click it and show what happens for AFTER seconds."""
        self.move(x, y)
        self.clicks.append((self.now(), x, y))
        self.show(0.35)
        xtest.fake_input(self.x, X.ButtonPress, 1)
        xtest.fake_input(self.x, X.ButtonRelease, 1)
        self.x.sync()
        self.show(after)

    def roll(self, notches, after=1.0, at=None):
        """Turn the wheel NOTCHES down (up when negative) with the pointer AT or in the middle of the top window."""
        if not at:
            left, top, width, height = self.area()
            at = (left + width - 60, top + height // 2)
        self.move(*at)
        start = self.now()
        for _ in range(abs(notches)):
            xtest.fake_input(self.x, X.ButtonPress, 4 if notches < 0 else 5)
            xtest.fake_input(self.x, X.ButtonRelease, 4 if notches < 0 else 5)
            self.x.sync()
            time.sleep(0.09)
        self.keep.append((start, self.now(), 1))
        self.show(after)

    # --- finding things -------------------------------------------------------

    def keyboard(self, window):
        window.set_input_focus(X.RevertToParent, X.CurrentTime)
        self.x.sync()

    def top(self):
        """The topmost window: a dialog when one is open, else the main window or a terminal."""
        for window in reversed(self.x.screen().root.query_tree().children):
            try:
                if window.get_attributes().map_state == X.IsViewable and window.get_geometry().width > 100:
                    return window
            except Exception:
                continue
        return self.main

    def area(self):
        window = self.top()
        origin, size = self.origin(window), window.get_geometry()
        left, top = max(0, -origin.x), max(0, -origin.y)
        return left, top, min(size.width, SCREEN[0] - left), min(size.height, STAGE[3] - top)

    def picture(self, area):
        image = self.eyes.grab(dict(zip(('left', 'top', 'width', 'height'), area)))
        return Image.frombytes('RGB', image.size, image.rgb)

    def lines(self, area=None):
        """Every line of text in AREA of the screen: [(text, left, top, width, height)] per word."""
        area = area or self.area()
        red, green, _ = self.picture(area).split()

        def read(picture):
            data = io.BytesIO()
            picture.resize((picture.width * 2, picture.height * 2), Image.LANCZOS).save(data, 'PPM')
            text = subprocess.run(['tesseract', '-', '-', '-l', 'rus+eng', '--psm', '11', '-c', 'tessedit_create_tsv=1'], input=data.getvalue(),
                                  capture_output=True, check=True, env=dict(os.environ, OMP_THREAD_LIMIT='4')).stdout.decode()
            found = {}
            for row in csv.DictReader(io.StringIO(text), delimiter='\t', quoting=csv.QUOTE_NONE):
                if row['text'] and row['text'].strip():
                    box = [int(row[k]) // 2 for k in ('left', 'top', 'width', 'height')]
                    found.setdefault((row['block_num'], row['par_num'], row['line_num']), []).append(
                        (row['text'], box[0] + area[0], box[1] + area[1], box[2], box[3]))
            return list(found.values())
        # In the red channel a blue button melts into the dark page and leaves only its caption; blue links and
        # red buttons are read from the green one.
        with ThreadPoolExecutor(2) as pool:
            return sum(pool.map(read, map(ImageOps.invert, (red, green))), [])

    def spots(self, caption, area=None):
        """Every CAPTION on screen from the top down: the x and y of its centre and half of its width."""
        wanted, found = plain(caption), []
        for words in self.lines(area):
            for first in range(len(words)):
                best = None
                for last in range(first, min(len(words), first + caption.count(' ') + 3)):
                    text = plain(''.join(w[0] for w in words[first:last + 1]))
                    ratio = SequenceMatcher(None, wanted, text).ratio()
                    if ratio > 0.84 and (not best or ratio > best[0]):
                        best = (ratio, words[first], words[last])
                if best:
                    _, a, b = best
                    spot = ((a[1] + b[1] + b[3]) // 2, a[2] + a[4] // 2, (b[1] + b[3] - a[1]) // 2)
                    if all(abs(spot[0] - s[0]) > 25 or abs(spot[1] - s[1]) > 12 for s in found):
                        found.append(spot)
        return sorted(found, key=lambda s: (s[1], s[0]))

    def spot(self, caption, nth=0, area=None, timeout=20):
        deadline = time.monotonic() + timeout
        while True:
            found = self.spots(caption, area)
            if len(found) > (nth if nth >= 0 else -nth - 1):
                return found[nth]
            if time.monotonic() > deadline:
                self.shot('missing')
                raise SystemExit(f'"{caption}" [{nth}] is not on the screen: {found}, see {self.work}/missing.png\n' +
                                 '\n'.join(' '.join(w[0] for w in line) for line in self.lines(area)))
            time.sleep(0.3)

    def press(self, caption, text=None, nth=0, after=1.2, area=None):
        """Point at the control called CAPTION, explain it with TEXT and click it."""
        x, y, half = self.spot(caption, nth, area)
        x += half - 2               # the pointer hangs down to the right, so the caption stays readable
        if text:
            self.move(x, y)
            self.say(text)
        self.tap(x, y, after)

    def page(self, name, text=None, after=1.2):
        self.press(name, text, area=(0, 60, 330, 420), after=after)

    def point(self, caption, text, nth=0, area=None):
        """Explain something without clicking it."""
        x, y, half = self.spot(caption, nth, area)
        self.move(x + half + 6, y + 2)
        self.say(text)

    def reveal(self, path, text, *lines):
        """Open the file PATH in a text editor and say TEXT; then frame the line of every (piece of it, explanation)."""
        clean = {k: v for k, v in self.env.items() if k not in ('LD_LIBRARY_PATH', 'GTK_THEME')}
        settings = self.work / 'editor/glib-2.0/settings/keyfile'
        settings.parent.mkdir(parents=True, exist_ok=True)
        settings.write_text("[org/gnome/TextEditor]\ncustom-font='Monospace 18'\nuse-system-font=false\nrestore-session=false\n")
        editor = subprocess.Popen(['/usr/bin/gnome-text-editor', '--standalone', path], stdout=subprocess.DEVNULL,
                                  stderr=subprocess.DEVNULL, env=dict(clean, GSK_RENDERER='cairo', GDK_BACKEND='x11',
                                                                    GSETTINGS_BACKEND='keyfile',
                                                                    XDG_CONFIG_HOME=str(self.work / 'editor'),
                                                                    XDG_DATA_HOME=tempfile.mkdtemp(dir=self.work)))
        window = self.place(Path(path).name, (120, 60, 1680, 840))
        self.keyboard(window)
        time.sleep(1)
        self.say(text)
        for caption, explanation in lines:
            page = (120, 130, 1680, 770)
            _, y, _ = self.spot(caption, area=page)
            words = [w for line in self.lines(page) for w in line if abs(w[2] + w[4] // 2 - y) < 15]
            left, right = min(w[1] for w in words), max(w[1] + w[3] for w in words)
            start = self.now()
            self.say(explanation)
            self.frames_drawn.append((start, self.now(), left - 14, y - 26, right + 14, y + 26))
        editor.terminate()
        editor.wait(20)
        self.wait(lambda: self.top().id == self.main.id, 20, what='the closed editor')
        self.keyboard(self.main)

    def write(self, text, pace=0.045):
        start = self.now()
        self.type(text, pace)
        self.keep.append((start, self.now(), 1))
        self.show(0.6)

    def choose(self, folder, name, text=None):
        """Pick NAME from the bookmarked FOLDER in the system's file dialog."""
        window = self.find('Open F')
        window.configure(x=300, y=60, width=1320, height=840)
        self.x.sync()
        time.sleep(1.5)
        self.keyboard(window)
        if text:
            self.say(text)
        self.press(folder, area=(300, 60, 236, 780), after=0.8)
        self.press(name, area=(540, 100, 1080, 740), after=0.8)
        self.press('Выбрать', area=(1300, 840, 320, 60), after=0.8)
        self.keyboard(self.main)

    def state(self, *wanted, timeout=120):
        return self.fast(lambda: next((s for s in self.sessions() if s['state'] in wanted), None), timeout,
                         f'a session in {wanted}')

    # --- output ---------------------------------------------------------------

    def timeline(self):
        """Merge kept intervals; returns them and the function from recorded to shown time."""
        parts = []
        for start, end, speed in sorted(self.keep):
            if parts and start <= parts[-1][1] + 0.05 and speed == parts[-1][2]:
                parts[-1][1] = max(parts[-1][1], end)
            elif end > start:
                parts.append([max(start, parts[-1][1]) if parts else start, end, speed])
        parts = [p for p in parts if p[1] - p[0] > 1 / FPS]

        def shown(moment):
            total = 0
            for start, end, speed in parts:
                if moment <= start:
                    break
                total += (min(moment, end) - start) / speed
            return total
        return parts, shown

    def subtitles(self, shown, parts, length):
        width, height = SCREEN
        name = f'{self.number}. {self.chapter.title}'
        lines = ['[Script Info]', 'ScriptType: v4.00+', f'PlayResX: {width}', f'PlayResY: {height}', 'WrapStyle: 0',
                 'ScaledBorderAndShadow: yes', '', '[V4+ Styles]',
                 'Format: Name, Fontname, Fontsize, PrimaryColour, SecondaryColour, OutlineColour, BackColour, Bold, Italic, '
                 'Underline, StrikeOut, ScaleX, ScaleY, Spacing, Angle, BorderStyle, Outline, Shadow, Alignment, MarginL, '
                 'MarginR, MarginV, Encoding',
                 f'Style: Bar,{FONT},20,&H00482E16,&H0,&H0,&H0,0,0,0,0,100,100,0,0,1,0,0,7,0,0,0,1',
                 f'Style: Name,{FONT},25,&H00F0C79B,&H0,&H0,&H0,1,0,0,0,100,100,0,0,1,0,0,4,0,0,0,1',
                 f'Style: Step,{FONT},35,&H00FFFFFF,&H0,&H0,&H0,0,0,0,0,100,100,0,0,1,0,0,4,470,40,0,1',
                 f'Style: Fast,{FONT},30,&H00FFFFFF,&H0,&H00482E16,&H00482E16,1,0,0,0,100,100,0,0,3,10,0,9,0,30,30,1',
                 f'Style: Ring,{FONT},20,&HFF000000,&H0,&H002A6BFF,&H0,0,0,0,0,100,100,0,0,1,6,0,7,0,0,0,1',
                 '', '[Events]', 'Format: Layer, Start, End, Style, Name, MarginL, MarginR, MarginV, Effect, Text']

        def add(layer, start, end, style, text):
            lines.append(f'Dialogue: {layer},{ass_time(start)},{ass_time(end)},{style},,0,0,0,,{text}')
        top = STAGE[3]
        add(0, 0, length, 'Bar', f'{{\\pos(0,0)\\p1}}m 0 {top} l {width} {top} {width} {height} 0 {height}{{\\p0}}')
        add(1, 0, length, 'Name', f'{{\\pos(40,{(top + height) // 2})\\clip(0,{top},440,{height})}}' + name.replace('\n', '\\N'))
        starts = [shown(moment) for moment, _ in self.steps] + [length]
        for (_, text), start, end in zip(self.steps, starts, starts[1:]):
            if end > start:
                add(1, start, end, 'Step', f'{{\\pos(470,{(top + height) // 2})}}{text}')
        for moment, x, y in self.clicks:
            start = shown(moment)
            add(2, start, start + 0.75, 'Ring',
                f'{{\\pos({x},{y})\\fscx60\\fscy60\\t(0,350,\\fscx130\\fscy130)\\fad(0,250)\\p1}}'
                'm -26 0 b -26 -14 -14 -26 0 -26 b 14 -26 26 -14 26 0 b 26 14 14 26 0 26 b -14 26 -26 14 -26 0{\\p0}')
        for start, end, left, top, right, bottom in self.frames_drawn:
            add(2, shown(start), shown(end), 'Ring', f'{{\\pos(0,0)\\p1}}m {left} {top} l {right} {top} {right} {bottom} '
                                                     f'{left} {bottom}{{\\p0}}')
        for start, end, speed in parts:
            if speed > 1:
                add(2, shown(start), shown(end), 'Fast', f'ускорено в {speed} раз')
        path = self.work / 'captions.ass'
        path.write_text('\n'.join(lines) + '\n')
        return path

    def encode(self, target):
        parts, shown = self.timeline()
        length = shown(float('inf')) + 0.8
        captions = self.subtitles(shown, parts, length)
        graph = [f'[0:v]split={len(parts)}' + ''.join(f'[s{i}]' for i in range(len(parts)))]
        for i, (start, end, speed) in enumerate(parts):
            graph.append(f'[s{i}]trim={start:.3f}:{end:.3f},setpts=(PTS-STARTPTS)/{speed}[p{i}]')
        graph.append(''.join(f'[p{i}]' for i in range(len(parts))) + f'concat=n={len(parts)}:v=1,fps={FPS},'
                     f'tpad=stop_mode=clone:stop_duration=0.8,ass={captions},format=yuv420p[out]')
        script = self.work / 'graph.txt'
        script.write_text(';\n'.join(graph))
        record_video(['-i', self.video, '-/filter_complex', script, '-map', '[out]'], target)
        make_gif(target)
        return length


def record_video(source, target):
    subprocess.run(['ffmpeg', '-loglevel', 'error', '-y', *map(str, source), '-r', str(FPS), '-c:v', 'libx264', '-preset',
                    'slow', '-crf', '19', '-profile:v', 'high', '-pix_fmt', 'yuv420p', '-movflags', '+faststart',
                    str(target)], check=True)


def make_gif(video):
    """The same chapter, small enough for a page."""
    subprocess.run(['ffmpeg', '-loglevel', 'error', '-y', '-i', str(video), '-filter_complex',
                    'fps=8,scale=1120:-1:flags=lanczos,split[a][b];[a]palettegen=max_colors=128:stats_mode=diff[p];'
                    '[b][p]paletteuse=dither=none:diff_mode=rectangle', str(video.with_suffix('.gif'))], check=True)


def card(target, title, text, seconds):
    """A still title between the chapters."""
    with tempfile.TemporaryDirectory() as folder:
        page = Path(folder) / 'card.ass'
        page.write_text(f"""[Script Info]
ScriptType: v4.00+
PlayResX: {SCREEN[0]}
PlayResY: {SCREEN[1]}
WrapStyle: 0

[V4+ Styles]
Format: Name, Fontname, Fontsize, PrimaryColour, SecondaryColour, OutlineColour, BackColour, Bold, Italic, Underline, StrikeOut, ScaleX, ScaleY, Spacing, Angle, BorderStyle, Outline, Shadow, Alignment, MarginL, MarginR, MarginV, Encoding
Style: Title,{FONT},84,&H00FFFFFF,&H0,&H0,&H0,1,0,0,0,100,100,0,0,1,0,0,2,180,180,560,1
Style: Text,{FONT},42,&H00F0D9C4,&H0,&H0,&H0,0,0,0,0,100,100,0,0,1,0,0,8,240,240,560,1

[Events]
Format: Layer, Start, End, Style, Name, MarginL, MarginR, MarginV, Effect, Text
Dialogue: 0,0:00:00.00,0:01:00.00,Title,,0,0,0,,{title}
Dialogue: 0,0:00:00.00,0:01:00.00,Text,,0,0,0,,{text}
""")
        record_video(['-f', 'lavfi', '-i', f'color=c=0x162E48:s={SCREEN[0]}x{SCREEN[1]}:r={FPS}:d={seconds}',
                      '-vf', f'ass={page}'], target)


def join(out):
    with tempfile.TemporaryDirectory() as folder:
        folder, files = Path(folder), []

        def add(name, title, text, seconds):
            card(folder / f'{name}.mp4', title, text, seconds)
            files.append(folder / f'{name}.mp4')
        add('start', 'AgentProof Endpoint Protection',
            'Пошаговый показ приложения на Linux: все страницы и все кнопки', 5)
        marks, position = [], 5.0
        for number, chapter in enumerate(CHAPTERS, 1):
            add(str(number), f'{number}. {chapter.title}', chapter.about, 3.5)
            files.append(out / f'{chapter.name}.mp4')
            marks.append((position, f'{number}. {chapter.title}'))
            position += 3.5 + float(subprocess.run(
                ['ffprobe', '-v', 'error', '-show_entries', 'format=duration', '-of', 'csv=p=0', files[-1]],
                capture_output=True, text=True, check=True).stdout)
        listing = folder / 'list.txt'
        listing.write_text(''.join(f"file '{f}'\n" for f in files))
        meta = folder / 'meta.txt'
        edges = [m for m, _ in marks[1:]] + [position]
        meta.write_text(';FFMETADATA1\n' + ''.join(
            f'[CHAPTER]\nTIMEBASE=1/1000\nSTART={round(s * 1000)}\nEND={round(e * 1000)}\ntitle={t}\n'
            for (s, t), e in zip(marks, edges)))
        subprocess.run(['ffmpeg', '-loglevel', 'error', '-y', '-f', 'concat', '-safe', '0', '-i', listing, '-i', meta,
                        '-map', '0:v', '-map_metadata', '1', '-c', 'copy', '-movflags', '+faststart',
                        out / 'walkthrough.mp4'], check=True)
        for start, title in marks:
            print(f'{int(start) // 60:02}:{int(start) % 60:02}  {title}')


VIEWS = dict(terminal='crop=950:760:0:0,', desktop='crop=960:620:955:70,', both='')


def explain(out, chapter, number):
    """Enlarge and caption the clips of an existing recording; a clip freezes while its caption is being read."""
    with tempfile.TemporaryDirectory() as folder:
        walk = SimpleNamespace(work=Path(folder), number=number, chapter=chapter, clicks=[], steps=[], frames_drawn=[])
        graph, position = [], 0
        for i, (start, end, view, text) in enumerate(chapter.clips):
            seconds = max(end - start, 2.4, len(text) / 15)
            graph.append(f'[0:v]trim={start}:{end},setpts=PTS-STARTPTS,{VIEWS[view]}scale={SCREEN[0]}:{STAGE[3]}:'
                         'force_original_aspect_ratio=decrease:force_divisible_by=2:flags=lanczos,'
                         f'pad={SCREEN[0]}:{SCREEN[1]}:(ow-iw)/2:({STAGE[3]}-ih)/2,setsar=1,fps={FPS},'
                         f'tpad=stop_mode=clone:stop_duration={seconds},trim=duration={seconds}[p{i}]')
            walk.steps.append((position, text))
            position += seconds
        captions = Walk.subtitles(walk, lambda moment: moment, [], position)
        graph.append(''.join(f'[p{i}]' for i in range(len(chapter.clips))) +
                     f'concat=n={len(chapter.clips)}:v=1,ass={captions},format=yuv420p[out]')
        script = walk.work / 'graph.txt'
        script.write_text(';\n'.join(graph))
        target = out / f'{chapter.name}.mp4'
        record_video(['-i', Path(__file__).parent / chapter.source, '-/filter_complex', script, '-map', '[out]'], target)
        make_gif(target)
    print(f'{chapter.name}: {position:.0f} s', flush=True)


def inside(out, work, name):
    number = [c.name for c in CHAPTERS].index(name) + 1
    chapter = CHAPTERS[number - 1]
    walk = Walk(work, number, chapter)
    try:
        chapter.play(walk)
        walk.show(1.2)
    except BaseException:
        walk.shot('failed')
        raise
    finally:
        walk.close()
    length = walk.encode(out / f'{name}.mp4')
    print(f'{name}: {length:.0f} s', flush=True)


def outside(out, name, keep):
    """Give the chapter a private home, D-Bus session and display, then record it there."""
    work = Path(tempfile.mkdtemp(prefix='agentproof-walk-'))
    for folder in ('home', 'config/xdg-desktop-portal', 'state', 'run'):
        (work / folder).mkdir(parents=True, mode=0o700)
    (work / 'config/xdg-desktop-portal/portals.conf').write_text('[preferred]\ndefault=gtk\n')
    environment = {k: v for k, v in os.environ.items() if k not in ('WAYLAND_DISPLAY', 'XDG_SESSION_TYPE', 'DISPLAY')}
    environment.update(HOME=str(work / 'home'), XDG_CONFIG_HOME=str(work / 'config'), XDG_STATE_HOME=str(work / 'state'),
                       XDG_RUNTIME_DIR=str(work / 'run'), XDG_CURRENT_DESKTOP='GTK', GTK_THEME='Adwaita:dark',
                       GTK_USE_PORTAL='0', LC_ALL='ru_RU.UTF-8', XCURSOR_THEME='breeze_cursors', XCURSOR_SIZE='40',
                       NO_AT_BRIDGE='1')
    done = subprocess.run(['xvfb-run', '-a', '-s', f'-screen 0 {SCREEN[0]}x{SCREEN[1]}x24 -nolisten tcp',
                           '/usr/bin/dbus-run-session', '--', sys.executable, __file__, str(out), name,
                           '--inside', str(work)], env=environment)
    if keep or done.returncode:
        print(f'Kept {work}')
    else:
        shutil.rmtree(work, ignore_errors=True)
    return done.returncode


def main():
    parser = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    parser.add_argument('out', type=Path)
    parser.add_argument('chapters', nargs='*')
    parser.add_argument('--keep', action='store_true', help='keep the raw recording and the state')
    parser.add_argument('--join', action='store_true', help='make the full video of the recorded chapters')
    parser.add_argument('--inside', type=Path, help=argparse.SUPPRESS)
    arguments = parser.parse_args()
    out = arguments.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    if arguments.inside:
        return inside(out, arguments.inside, *arguments.chapters)
    if arguments.join:
        return join(out)
    for name in arguments.chapters or [c.name for c in CHAPTERS]:
        number, chapter = next((i, c) for i, c in enumerate(CHAPTERS, 1) if c.name == name)
        if chapter.clips:
            explain(out, chapter, number)
            continue
        if code := outside(out, name, arguments.keep):
            sys.exit(code)


if __name__ == '__main__':
    main()
