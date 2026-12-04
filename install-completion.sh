#!/usr/bin/env bash
# Install the command `auth` and its bash completion for this user. See README.md, section "Command auth".
# The command runs the run.sh next to this script. If this folder moves, run this script again.
set -euo pipefail
dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
bin="$HOME/.local/bin"
command="$bin/auth"
completions="${BASH_COMPLETION_USER_DIR:-${XDG_DATA_HOME:-$HOME/.local/share}/bash-completion}/completions"
marker="# Written by install-completion.sh of maya-agent-kit tools/auth"

# True if the script can write the file: it does not exist, this script wrote it, or it has a line that matches $2.
can_write() {
    [[ -e "$1" || -L "$1" ]] || return 0
    [[ -f "$1" && ! -L "$1" ]] || return 1
    grep -qxF -- "$marker" "$1" || grep -qE -- "$2" "$1"
}

# Write stdin to the file in one step, so that a failure leaves no partial file.
write() {
    mkdir -p "$(dirname "$1")"
    local temp
    temp="$(mktemp "$1.XXXXXX")"
    cat > "$temp"
    chmod "$2" "$temp"
    mv -f "$temp" "$1"
    echo "wrote $1"
}

# The second patterns match the files of the earlier manual installation.
for check in "$command|^exec \"?.*/tools/auth/run\.sh\"? \"\\\$@\"\$" "$completions/auth|_python_argcomplete"; do
    if ! can_write "${check%%|*}" "${check#*|}"; then
        echo "error: ${check%%|*} exists and is not from this script; move or delete it, then run this script again" >&2
        exit 1
    fi
done

"$dir/run.sh" --help > /dev/null     # makes or updates the venv

printf '#!/usr/bin/env bash\n%s\nexec %q "$@"\n' "$marker" "$dir/run.sh" | write "$command" 755

# Not the script register-python-argcomplete: its first line has the path of the venv, which can be old after a move.
if script="$("$dir/.venv/bin/python" -c 'import argcomplete; print(argcomplete.shellcode(["auth"], shell="bash"))' 2> /dev/null)"; then
    printf '%s\n%s\n' "$marker" "$script" | write "$completions/auth" 644
else
    {
        echo "warning: argcomplete is missing or damaged in $dir/.venv; no completion was written. To fix this, run:"
        printf '  %q -m pip install --force-reinstall -r %q\n' "$dir/.venv/bin/python" "$dir/requirements.txt"
        printf '  %q\n' "$dir/install-completion.sh"
    } >&2
fi

case ":$PATH:" in
    *":$bin:"*) ;;
    *)
        {
            echo "warning: $bin is not on the PATH. To fix this, add this line to ~/.bashrc, then open a new terminal:"
            echo '  export PATH="$HOME/.local/bin:$PATH"'
        } >&2 ;;
esac
echo "open a new terminal to use auth"
