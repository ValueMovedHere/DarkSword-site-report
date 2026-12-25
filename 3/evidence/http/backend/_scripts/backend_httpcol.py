"""Thin wrapper reusing the C2 collector library (kept beside this script copy for self-containment)."""
import os, sys
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..', 'c2', '_scripts')))
from c2_httpcol import Collector, CHROME_UA, IPHONE_UA, CURL_UA, GOOGLEBOT_UA, find_links
