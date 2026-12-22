import os
import sys

# Let tests under tests/ import converters / health / scrip from the parent directory directly
FILES_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if FILES_DIR not in sys.path:
    sys.path.insert(0, FILES_DIR)