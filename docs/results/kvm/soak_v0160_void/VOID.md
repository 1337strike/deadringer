# Void: recorded with the sensor of v0.16.0

This run is kept as it was recorded and must not be quoted. The sensor of v0.16.0 kept at most 1,024
processes and never forgot finished ones. After 142 seconds it missed every new process: events per
5-second window fell from about 60,000 to about 650 while the work went on. Its false-alarm rate comes
from an almost blind sensor. v0.17.0 fixes this; the repeat is in `../soak2/`.
