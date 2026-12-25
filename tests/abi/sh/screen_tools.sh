# Programs that open the terminal but work from a pipe.
seq 5 | more | cat; seq 5 | less | cat; clear | od -c | head -2; reset >/dev/null 2>&1; echo "rc $?"
stty </dev/null; echo "rc $?"; tty </dev/null; echo "rc $?"; mesg </dev/null; true; script 2>/dev/null; resize </dev/null >/dev/null 2>&1; true
