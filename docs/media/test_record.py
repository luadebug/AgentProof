"""Host recorder checks: python -I -m unittest discover -s docs/media -p test_record.py."""
import importlib.util
import json
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from PIL import Image


def load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


record = load('record')
guest = load('record_guest')


class Monitor:
    """Small QMP peer, with unsolicited events between replies, and a deterministic guest framebuffer."""
    def __init__(self, directory):
        self.path = Path(directory) / 'qmp.sock'
        self.socket = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.socket.bind(str(self.path))
        self.socket.listen(1)
        self.thread = threading.Thread(target=self.serve)
        self.error = None
        self.thread.start()

    def serve(self):
        try:
            connection, _ = self.socket.accept()
            with connection, connection.makefile('rwb') as stream:
                def reply(value):
                    stream.write(json.dumps(value).encode() + b'\n')
                    stream.flush()
                reply({'QMP': {'version': {'qemu': {'major': 9}}}})
                for line in stream:
                    command = json.loads(line)
                    reply({'event': 'DEVICE_TRAY_MOVED', 'data': {'tray-open': False}})
                    name = command['execute']
                    if name == 'disconnect':
                        return
                    if name == 'refuse':
                        reply({'error': {'class': 'GenericError', 'desc': 'display is unavailable'}})
                    else:
                        if name == 'screendump':
                            image = Image.new('RGB', (5, 4))
                            image.putdata([(x * 30, y * 40, 100) for y in range(4) for x in range(5)])
                            image.save(command['arguments']['filename'])
                        reply({'return': {}})
        except Exception as error:
            self.error = error

    def close(self):
        self.socket.close()
        self.thread.join(timeout=2)
        if self.thread.is_alive():
            raise AssertionError('QMP peer did not stop')
        if self.error:
            raise self.error


class QmpTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.monitor = Monitor(self.directory.name)
        self.qmp = record.QMP(self.monitor.path, Path(self.directory.name))

    def tearDown(self):
        self.qmp.close()
        self.monitor.close()
        self.directory.cleanup()

    def test_screendump_is_cropped_in_guest_pixels_and_encoded_as_bgra(self):
        screen = record.QmpScreen(self.qmp)
        shot = screen.grab(dict(left=1, top=1, width=2, height=2))
        self.assertEqual(shot.size, (2, 2))
        self.assertEqual(shot.pixel(0, 0), (30, 40, 100))
        self.assertEqual(shot.pixel(1, 1), (60, 80, 100))
        self.assertEqual(shot.rgb[:3], bytes((30, 40, 100)))
        self.assertEqual(shot.raw[:3], bytes((100, 40, 30)))

    def test_capture_encodes_the_guest_framebuffer_losslessly(self):
        recorder = record.Recorder.__new__(record.Recorder)
        recorder.work, recorder.screen = Path(self.directory.name), record.QmpScreen(self.qmp)
        with patch.object(record, 'SCREEN', (5, 4)):
            recorder.start_capture()
            try:
                deadline = time.monotonic() + 2
                while recorder.frames < 2 and not recorder.capture_error and time.monotonic() < deadline:
                    time.sleep(0.01)
            finally:
                recorder.stopping.set()
                recorder.capture.join()
                recorder.ffmpeg.stdin.close()
                status = recorder.ffmpeg.wait()
            self.assertIsNone(recorder.capture_error)
            self.assertEqual(status, 0)
            self.assertGreaterEqual(recorder.frames, 2)
        image = Path(self.directory.name) / 'decoded.png'
        subprocess.run(['ffmpeg', '-loglevel', 'error', '-i', str(recorder.video), '-frames:v', '1', str(image)],
                       check=True, capture_output=True)
        with Image.open(image) as decoded:
            self.assertEqual(decoded.size, (5, 4))
            self.assertEqual(decoded.convert('RGB').getpixel((1, 1)), (30, 40, 100))

    def test_offscreen_capture_is_refused_instead_of_padding_a_fake_image(self):
        screen = record.QmpScreen(self.qmp)
        with self.assertRaisesRegex(ValueError, 'exceeds guest display'):
            screen.grab(dict(left=4, top=0, width=2, height=2))

    def test_offscreen_input_is_refused(self):
        for x, y in [(-1, 0), (5, 0), (0, 4)]:
            with self.subTest(x=x, y=y), self.assertRaisesRegex(ValueError, 'outside guest display'):
                self.qmp.move(x, y, (5, 4))

    def test_monitor_error_is_not_mistaken_for_an_event(self):
        with self.assertRaisesRegex(RuntimeError, 'display is unavailable'):
            self.qmp.command('refuse')

    def test_monitor_disconnect_is_reported(self):
        with self.assertRaisesRegex(ConnectionError, 'disconnected'):
            self.qmp.command('disconnect')


class TurnTests(unittest.TestCase):
    @staticmethod
    def message(role, **fields):
        return dict(type='message', message=dict(role=role, **fields))

    def test_a_completed_tool_and_final_answer_end_the_wait(self):
        self.assertTrue(record.completed_turn([
            self.message('user'), self.message('assistant', stopReason='toolUse'),
            self.message('toolResult'), self.message('assistant', stopReason='stop')]))

    def test_a_partial_tool_exchange_does_not_end_the_wait(self):
        self.assertFalse(record.completed_turn([
            self.message('user'), self.message('assistant', stopReason='toolUse'), self.message('toolResult')]))

    def test_a_failed_answer_and_answer_without_a_tool_are_refused(self):
        for entries in [
            [self.message('user'), self.message('assistant', stopReason='stop')],
            [self.message('user'), self.message('toolResult'), self.message('assistant', stopReason='error')],
        ]:
            with self.subTest(entries=entries), self.assertRaisesRegex(SystemExit, 'Incomplete command'):
                record.completed_turn(entries)


class GuestDataTests(unittest.TestCase):
    def test_log_offsets_exclude_prior_turns_and_incomplete_trailing_lines(self):
        with tempfile.TemporaryDirectory() as directory:
            log = Path(directory) / 'agentproof/session/home/omp/sessions/project/log.jsonl'
            log.parent.mkdir(parents=True)
            log.write_text(json.dumps(TurnTests.message('user', text='old')) + '\n')
            offsets = guest.main(dict(op='offsets', state=directory))
            with log.open('a') as stream:
                stream.write(json.dumps(TurnTests.message('user', text='новый')) + '\n')
                stream.write('{"type":"message"')
            entries = guest.main(dict(op='messages', state=directory, offsets=offsets))
            self.assertEqual(entries, [TurnTests.message('user', text='новый')])

    def test_guest_command_keeps_unicode_argument_and_input_boundaries(self):
        result = guest.main(dict(op='run', argv=[sys.executable, '-I', '-c',
                            'import json,sys; print(json.dumps([sys.argv[1:],sys.stdin.read()]))',
                            'проект с пробелом', 'quote"and\\'], input='ввод\n'))
        self.assertEqual(result['status'], 0)
        self.assertEqual(json.loads(result['stdout']), [['проект с пробелом', 'quote"and\\'], 'ввод\n'])


if __name__ == '__main__':
    unittest.main()
