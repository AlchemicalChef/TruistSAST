"""Put webassess/ on sys.path so tests can import scope, httpclient, assess, scan directly."""
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))  # .../webassess
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]))  # repo root → shared engine.py
