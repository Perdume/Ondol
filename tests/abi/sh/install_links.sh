mkdir b; /bin/busybox --install -s b; ls b | wc -l; readlink b/ls; b/echo through a link; b/sh -c 'echo shell $0' me; PATH=$PWD/b:$PATH; b/seq 3 | b/tac
/bin/busybox --install h 2>&1 | sort -u | wc -l; mkdir h; /bin/busybox --install h; [ h/cat -ef h/ls ] && echo hard links; echo x | h/cat; /bin/busybox --list | wc -l
/bin/busybox nosuch; echo $?; ln -s /bin/busybox nosuch; ./nosuch; echo $?; cp /bin/busybox ls; ./ls ls; chmod 000 ls; ./ls; echo $?
ls -l /bin/busybox | awk '{ print $5 }'; sha256sum /bin/busybox /bin/sqlite3 /bin/faulttest
