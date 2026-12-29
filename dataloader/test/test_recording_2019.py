from datetime import datetime

import pytest

from dataloader.direction import Direction
from dataloader.recording_2019 import Recording2019


@pytest.mark.parametrize('exploit_start', [20, 30])
def test_exploit_time_uses_recorded_start_not_warmup(tmp_path, exploit_start):
    (tmp_path / 'sample.txt').write_text('1 12:00:00.000000000 0 1000 app 42 > read fd=3\n')
    row = ['image', 'sample', 'True', '10', '40', str(exploit_start)]
    recording = Recording2019(row, str(tmp_path), Direction.BOTH)

    exploit = recording.metadata()['time']['exploit'][0]
    first_syscall = datetime(1970, 1, 1, 12).timestamp()
    assert exploit['relative'] == exploit_start
    assert exploit['absolute'] == first_syscall + exploit_start - 2
