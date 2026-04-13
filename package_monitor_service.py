#!/usr/bin/env python3
import os
import sys
import subprocess
import time
import ast
import importlib
import logging
from pathlib import Path
from datetime import datetime
from threading import Thread
import tkinter as tk
from tkinter import messagebox
import queue

# Configure logging
logging.basicConfig(
    filename='/tmp/package_monitor.log',
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s'
)

class PackageMonitor:
    PACKAGE_MAPPING = {
        'cv2': 'opencv-python',
        'PIL': 'pillow',
        'sklearn': 'scikit-learn',
        'yaml': 'pyyaml',
        'scapy': 'scapy',
        'bs4': 'beautifulsoup4',
        'netfilterqueue': 'NetfilterQueue',
        'google': 'google-auth',
        'google_auth_oauthlib': 'google-auth-oauthlib',
        'googleapiclient': 'google-api-python-client',
        'pynput': 'pynput',
        'requests': 'requests',
        'pandas': 'pandas',
    }
    
    def __init__(self, watch_paths=None, check_interval=10, auto_install=False):
        self.watch_paths = watch_paths or [os.path.expanduser('~/Downloads/Python-Security-Tools-master')]
        self.check_interval = check_interval
        self.auto_install = auto_install
        self.missing_packages = set()
        self.confirmation_queue = queue.Queue()
        logging.info(f"Monitor initialized. Watching: {self.watch_paths}, auto_install={auto_install}")
    
    def extract_imports(self, file_path):
        """Extract all imports from a Python file."""
        imports = set()
        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                tree = ast.parse(f.read())
        except (SyntaxError, ValueError):
            return imports
        
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imports.add(alias.name.split('.')[0])
            elif isinstance(node, ast.ImportFrom):
                if node.module:
                    imports.add(node.module.split('.')[0])
        
        return imports
    
    def _get_local_modules(self):
        """Collect module names that correspond to local .py files in watched paths."""
        local_modules = set()
        for watch_path in self.watch_paths:
            path_obj = Path(watch_path)
            if not path_obj.exists():
                continue
            for py_file in path_obj.rglob('*.py'):
                local_modules.add(py_file.stem)
        return local_modules

    def get_all_imports(self):
        """Scan all Python files and extract imports."""
        all_imports = set()
        for watch_path in self.watch_paths:
            path_obj = Path(watch_path)
            if not path_obj.exists():
                continue
            
            for py_file in path_obj.rglob('*.py'):
                imports = self.extract_imports(str(py_file))
                all_imports.update(imports)
        
        local_modules = self._get_local_modules()
        return {imp for imp in all_imports if imp and not self._is_stdlib(imp) and imp not in local_modules}
    
    _KNOWN_STDLIB = {
        'abc', 'aifc', 'argparse', 'array', 'ast', 'asynchat', 'asyncio',
        'asyncore', 'atexit', 'audioop', 'base64', 'bdb', 'binascii',
        'binhex', 'bisect', 'builtins', 'bz2', 'calendar', 'cgi', 'cgitb',
        'chunk', 'cmath', 'cmd', 'code', 'codecs', 'codeop', 'collections',
        'colorsys', 'compileall', 'concurrent', 'configparser', 'contextlib',
        'contextvars', 'copy', 'copyreg', 'cProfile', 'crypt', 'csv',
        'ctypes', 'curses', 'dataclasses', 'datetime', 'dbm', 'decimal',
        'difflib', 'dis', 'distutils', 'doctest', 'email', 'encodings',
        'enum', 'errno', 'faulthandler', 'fcntl', 'filecmp', 'fileinput',
        'fnmatch', 'fractions', 'ftplib', 'functools', 'gc', 'getopt',
        'getpass', 'gettext', 'glob', 'grp', 'gzip', 'hashlib', 'heapq',
        'hmac', 'html', 'http', 'idlelib', 'imaplib', 'imghdr', 'imp',
        'importlib', 'inspect', 'io', 'ipaddress', 'itertools', 'json',
        'keyword', 'lib2to3', 'linecache', 'locale', 'logging', 'lzma',
        'mailbox', 'mailcap', 'marshal', 'math', 'mimetypes', 'mmap',
        'modulefinder', 'multiprocessing', 'netrc', 'nis', 'nntplib',
        'numbers', 'operator', 'optparse', 'os', 'ossaudiodev', 'pathlib',
        'pdb', 'pickle', 'pickletools', 'pipes', 'pkgutil', 'platform',
        'plistlib', 'poplib', 'posix', 'posixpath', 'pprint', 'profile',
        'pstats', 'pty', 'pwd', 'py_compile', 'pyclbr', 'pydoc',
        'queue', 'quopri', 'random', 're', 'readline', 'reprlib',
        'resource', 'rlcompleter', 'runpy', 'sched', 'secrets', 'select',
        'selectors', 'shelve', 'shlex', 'shutil', 'signal', 'site',
        'smtpd', 'smtplib', 'sndhdr', 'socket', 'socketserver', 'sqlite3',
        'ssl', 'stat', 'statistics', 'string', 'stringprep', 'struct',
        'subprocess', 'sunau', 'symtable', 'sys', 'sysconfig', 'syslog',
        'tabnanny', 'tarfile', 'telnetlib', 'tempfile', 'termios', 'test',
        'textwrap', 'threading', 'time', 'timeit', 'tkinter', 'token',
        'tokenize', 'tomllib', 'trace', 'traceback', 'tracemalloc',
        'tty', 'turtle', 'turtledemo', 'types', 'typing', 'unicodedata',
        'unittest', 'urllib', 'uu', 'uuid', 'venv', 'warnings', 'wave',
        'weakref', 'webbrowser', 'winreg', 'winsound', 'wsgiref',
        'xdrlib', 'xml', 'xmlrpc', 'zipapp', 'zipfile', 'zipimport',
        'zlib', '_thread', '__future__',
    }

    def _is_stdlib(self, module_name):
        """Check if module is part of Python standard library."""
        if module_name in self._KNOWN_STDLIB:
            return True
        try:
            spec = importlib.util.find_spec(module_name)
            if spec is None:
                return False
            if spec.origin and ('site-packages' in spec.origin or 'dist-packages' in spec.origin):
                return False
            return True
        except (ImportError, AttributeError, ValueError, ModuleNotFoundError):
            return False
    
    def check_package_installed(self, module_name):
        """Check if a package is installed."""
        try:
            importlib.import_module(module_name)
            return True
        except ImportError:
            return False
    
    def get_pypi_name(self, module_name):
        """Get PyPI package name from module name."""
        return self.PACKAGE_MAPPING.get(module_name, module_name)
    
    def show_confirmation_dialog(self, package_name):
        """Show GUI dialog asking user to confirm installation."""
        root = tk.Tk()
        root.withdraw()  # Hide main window
        root.attributes('-topmost', True)  # Always on top
        
        message = f"Missing package detected:\n\n'{package_name}'\n\nWould you like to install it?"
        result = messagebox.askyesno("Package Installation", message)
        
        root.destroy()
        return result
    
    def install_package(self, package_name):
        """Install a package using pip."""
        try:
            logging.info(f"Installing {package_name}...")
            result = subprocess.run(
                [sys.executable, '-m', 'pip', 'install', '--user', package_name],
                capture_output=True,
                text=True,
                timeout=180
            )
            
            if result.returncode == 0:
                logging.info(f"Successfully installed {package_name}")
                importlib.invalidate_caches()
                return True
            else:
                logging.error(f"Failed to install {package_name}: {result.stderr}")
                return False
        except subprocess.TimeoutExpired:
            logging.error(f"Timeout installing {package_name}")
            return False
        except Exception as e:
            logging.error(f"Error installing {package_name}: {e}")
            return False
    
    def monitor(self):
        """Main monitoring loop."""
        logging.info("Package monitor service started")
        
        while True:
            try:
                imports = self.get_all_imports()
                
                for module in sorted(imports):
                    if not self.check_package_installed(module):
                        if module not in self.missing_packages:
                            pypi_name = self.get_pypi_name(module)
                            logging.warning(f"Missing package detected: {module} (PyPI: {pypi_name})")
                            self.missing_packages.add(module)
                            
                            if self.auto_install:
                                logging.info(f"Auto-installing {pypi_name}")
                                if self.install_package(pypi_name):
                                    self.missing_packages.discard(module)
                            else:
                                try:
                                    if self.show_confirmation_dialog(pypi_name):
                                        logging.info(f"User confirmed installation of {pypi_name}")
                                        if self.install_package(pypi_name):
                                            self.missing_packages.discard(module)
                                    else:
                                        logging.info(f"User declined installation of {pypi_name}")
                                except Exception as e:
                                    logging.error(f"Dialog error: {e}")
                    else:
                        self.missing_packages.discard(module)
                
                time.sleep(self.check_interval)
                
            except Exception as e:
                logging.error(f"Monitor error: {e}")
                time.sleep(self.check_interval)


def main():
    auto = '--auto' in sys.argv
    monitor = PackageMonitor(
        watch_paths=[os.path.expanduser('~/Downloads/Python-Security-Tools-master')],
        check_interval=10,
        auto_install=auto,
    )
    monitor.monitor()


if __name__ == '__main__':
    main()