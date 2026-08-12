"""Windows SCM adapter for one configured collector. Does not register itself.

The service identity supplies its own environment and must be able to read
the selected channel. Outside SCM, no telemetry is captured by this module.
"""
import os
import subprocess
import sys
from pathlib import Path

import servicemanager
import win32event
import win32service
import win32serviceutil

sys.path.insert(0, str(Path(__file__).resolve().parent))
from service_runner import command


class CollectorService(win32serviceutil.ServiceFramework):
    _svc_name_="THAPCollector"
    _svc_display_name_="THAP telemetry collector"

    def __init__(self, args):
        super().__init__(args)
        self.stopped=win32event.CreateEvent(None, True, False, None)

    def SvcStop(self):
        self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING)
        win32event.SetEvent(self.stopped)

    def SvcDoRun(self):
        args=command(os.environ["THAP_SOURCE"])
        # SCM's hosting process may be pythonservice.exe. Always select the
        # Python interpreter in this environment, never the service executable.
        args[0]=str(Path(sys.prefix, "python.exe").resolve(strict=True))
        proc=subprocess.Popen(args,stdin=subprocess.DEVNULL,creationflags=subprocess.CREATE_NO_WINDOW)
        try:
            while win32event.WaitForSingleObject(self.stopped,1000)==win32event.WAIT_TIMEOUT:
                if proc.poll() is not None:
                    servicemanager.LogErrorMsg("THAP collector exited. Check source access and enrollment.")
                    raise RuntimeError("Collector exited unexpectedly")
        finally:
            if proc.poll() is None:
                proc.terminate()
                proc.wait(timeout=10)


if __name__=="__main__":
    win32serviceutil.HandleCommandLine(CollectorService)
