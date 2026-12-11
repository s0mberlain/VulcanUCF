#!/usr/bin/env python3
"""Old name of vulcan_push.py (from before the rename to Vulcan UCF), kept so existing cron jobs
and alert actions keep working. Use vulcan_push.py for new setups."""

import pathlib
import runpy

runpy.run_path(str(pathlib.Path(__file__).with_name("vulcan_push.py")), run_name="__main__")
