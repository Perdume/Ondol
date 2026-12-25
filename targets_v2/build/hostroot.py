#!/usr/bin/env python3
"""build.json대로 게스트와 똑같은 절대 경로의 폴더를 만들고 그 안에서(chroot) 프로그램을 돌린다.
root가 아니면 unshare -r로 같은 일을 한다."""
import json, os, shutil, subprocess

HERE = os.path.dirname(os.path.abspath(__file__))
TCC = os.path.join(os.path.dirname(HERE), "tcc")


class HostRoot:
    def __init__(self, root, tcc=TCC):
        self.root = root
        self.tcc = tcc
        self.build = json.load(open(os.path.join(tcc, "build.json")))
        for guest, src in self.build["guest_files"].items():
            dst = root + guest
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            shutil.copyfile(os.path.join(tcc, src), dst)
            os.chmod(dst, 0o755)
        os.makedirs(root + "/tmp", exist_ok=True)

    def run(self, argv, cwd="/", env=None, **kw):
        # chroot(1)은 "/"로 옮겨 가므로 폴더는 그 안에서 다시 옮긴다. 정적 프로그램뿐이라 셸이 없어도 된다.
        def enter():
            os.chroot(self.root)
            os.chdir(cwd)

        env = dict(self.build["env"] if env is None else env)
        if os.geteuid() == 0:
            return subprocess.run(argv, executable=argv[0], preexec_fn=enter, env=env, **kw)
        return subprocess.run(["unshare", "-r", "--root=" + self.root, "--wd=" + cwd, *argv], env=env, **kw)

    def stage(self, name, cc, out, **kw):
        """build.json의 stage2나 stage3을 cc로 돌려 out을 만든다."""
        argv = [a.replace("{CC}", cc).replace("{OUT}", out) for a in self.build[name]]
        return self.run(argv, cwd=self.build["cwd"], **kw)
