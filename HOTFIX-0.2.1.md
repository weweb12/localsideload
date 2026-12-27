# LocalSideload 0.2.1 launcher hotfix
The 0.2.0 GUI could show Runtime manifest mismatch before running the engine.
The launcher now normalizes deserialized JSON arrays explicitly on Windows PowerShell 5.1 and PowerShell 7, including install history. It checks runtime file counts, required filenames, SHA-256 of every runtime file, missing/unexpected files, and duplicate entries. This does not circumvent integrity checks.
The title and subtitle encoding were fixed and USB-scan failures now show the exit code. The compiled 0.2.0 engine, DLL files and runtime manifest are unchanged.
Extract this complete package into a NEW folder and run Launch.cmd. First confirm the engine is verified, then Detect iPhone with the device unlocked and USB trust accepted. Check Apple connection is credential-free. Do not supply credentials until both tests pass. Physical Windows and iPhone testing remains pending.
