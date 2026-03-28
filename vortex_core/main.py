#!/usr/bin/env python3
from __future__ import print_function
from core.colors import end, red, white, bad, info
import sys
import json
import argparse
import core.config
import core.log

# Updated Fancy Banner for your project
print('''%s
\tVortexScan %sv1.0 (Core v3.1.5)
\tSecurity Intelligence Engine
%s''' % (red, white, end))

# ... (Keep your imports and logic same as before) ...

# Update the logger to reflect your project name
logger = core.log.setup_logger()
logger.info("Initializing Vortex Intelligence Core...")

# ... (Keep the rest of your core logic same as the original) ...