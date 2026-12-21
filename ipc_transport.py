"""Private managed-host transport for the actual HTTP handler, without network sockets."""
import os, re, sys, stat
def run(S,root):
 if not root.is_absolute() or not root.is_dir() or root.is_symlink() or root.stat().st_mode & 0o077:
  raise RuntimeError("IPC requires a private absolute spool directory")
 class PipeHandler(S.Handler):
  def __init__(self,source,sink):
   self.rfile=source;self.wfile=sink;self.client_address=("local-proxy",0);self.server=None
   self.handle()
  def setup(self):pass
  def finish(self):pass
  def address_string(self):return "local-proxy"
 # Startup, audit and all actual storage/HTTP handling are shared with direct mode.
 print("CodesbyFebin GitDrive Workspace Ultimate "+S.VERSION+" real Python backend ready via private IPC",file=sys.stderr,flush=True)
 print("READY "+sys.version.split()[0],flush=True)
 for line in sys.stdin:
  id=line.strip()
  if not re.fullmatch(r"[a-f0-9]{32}",id):
   print("Invalid IPC request frame",file=sys.stderr,flush=True);return
  req=root/(id+".req");res=root/(id+".res")
  try:
   if req.is_symlink() or not stat.S_ISREG(req.stat().st_mode):raise RuntimeError("Invalid IPC spool")
   with req.open("rb") as source,res.open("xb") as sink:PipeHandler(source,sink)
   print("OK "+id,flush=True)
  except Exception:
   S.LOG.exception("IPC request failed")
   print("ERR "+id,flush=True)
  finally:req.unlink(missing_ok=True)
