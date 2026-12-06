import os

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest
from PyQt6.QtWidgets import QApplication

from dnp3_master.app import MainWindow
from dnp3_master.decode import FrameDecoder

UNSOLICITED_EVENTS = (
    "05642e4401000a008299c8f182800020012801000200017d0500e3d0001601280100000001010000002a0128f68f"
    "0100000001140500006c06"
)


@pytest.fixture(scope="module")
def window():
    app = QApplication.instance() or QApplication([])
    window = MainWindow(None)
    yield window
    window.close()
    app.processEvents()


def test_clearing_the_events_resets_the_tab_count(window):
    measurements = FrameDecoder().decode("rx", bytes.fromhex(UNSOLICITED_EVENTS), 0.0).measurements
    window._measurements(measurements, "Unsolicited")
    assert window.tabs.tabText(1) == "Events (3)"
    window.events.clear_button.click()
    assert window.tabs.tabText(1) == "Events"
    assert window.events.tree.topLevelItemCount() == 0
    window._measurements(measurements[:1], "Unsolicited")
    assert window.tabs.tabText(1) == "Events (1)"
