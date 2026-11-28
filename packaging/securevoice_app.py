"""Entry point for the packaged executable (SecureVoice.exe / .app / Linux binary)."""
import multiprocessing

from securevoice.gui import main

if __name__ == "__main__":
    multiprocessing.freeze_support()
    main()
