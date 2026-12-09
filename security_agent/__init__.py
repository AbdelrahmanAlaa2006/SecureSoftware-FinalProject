"""CyberRange security review agent.

An AI-assisted, human-in-the-loop agent that reviews the changed lines of a Pull
Request, runs multiple security scanners, normalises and correlates their
findings, validates them against code context, maps them to STRIDE, and writes
Markdown + JSON reports. It never modifies, commits, or merges code.
"""
__version__ = "1.0.0"
