"""Kept for old instructions: the API now serves the web dashboard itself, so one server is enough."""
import runpy

runpy.run_module("start_server", run_name="__main__")
