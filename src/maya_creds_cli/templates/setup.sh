#!/bin/sh
# Set up this repository, then run setup.sh in each submodule. You can run it again.
# Give verbs to select the steps. Without a verb, all steps run. "setup.sh help" shows the verbs.
# 1. submodules: check out the submodules that have no checkout. Others stay as they are.
# 2. hooks: use .githooks/ as the hooks folder, if the repository has one.
# 3. skills: copy each <folder>/.claude/skills/<name>/SKILL.md into .claude/skills/<name>/. These small files
#    tell an agent to read the skill of the folder. A parent setup gives --nested to a submodule: then only
#    the parent's .claude/skills/ gets the files.
#    "skills --workspace DIR": copy only the small files of this repository into DIR/.claude/skills/, and do
#    nothing else. An agent runs it in a workspace that holds this repository as a clone, not as a submodule.
# The same verbs then run in each submodule.
# Keep the same as the copies in the other repositories.
set -eu
here="$(cd "$(dirname "$0")" && pwd)"

usage() {
    cat <<'EOF'
Usage: setup.sh [verb...]
       setup.sh skills --workspace DIR
Verbs. They run in this order, whatever the order that you give:
  submodules  Check out the submodules that have no checkout.
  hooks       Use .githooks/ as the hooks folder, if the repository has one.
  skills      Copy each <folder>/.claude/skills/<name>/SKILL.md into .claude/skills/<name>/.
  all         Do all the steps above. This is the default.
  help        Show this text.
The same verbs then run in each submodule. "skills" runs only in the top repository.
"skills --workspace DIR" copies only the small skill files of this repository into DIR/.claude/skills/.
EOF
}

if [ "${1:-}" = skills ] && [ "${2:-}" = --workspace ]; then
    [ $# -eq 3 ] || { usage >&2; exit 2; }
    [ -d "$3" ] || { echo "error: no folder '$3'" >&2; exit 2; }
    workspace="$(cd "$3" && pwd)"
    for skill in "$here"/.claude/skills/*/; do
        [ -f "${skill}SKILL.md" ] || continue
        target="$workspace/.claude/skills/$(basename "$skill")"
        mkdir -p "$target"
        cmp -s "${skill}SKILL.md" "$target/SKILL.md" || cp "${skill}SKILL.md" "$target/SKILL.md"
    done
    exit 0
fi
cd "$here"

nested=false
if [ "${1:-}" = --nested ]; then nested=true; shift; fi
[ $# -gt 0 ] || set -- all
do_submodules=false; do_hooks=false; do_skills=false
for verb in "$@"; do
    case $verb in
        submodules) do_submodules=true ;;
        hooks) do_hooks=true ;;
        skills) do_skills=true ;;
        all) do_submodules=true; do_hooks=true; do_skills=true ;;
        help|-h|--help) usage; exit 0 ;;
        *) echo "error: unknown verb '$verb'" >&2; usage >&2; exit 2 ;;
    esac
done

if [ "$do_submodules" = true ]; then
    git submodule status | sed -n 's/^-[0-9a-f]* \(.*\)$/\1/p' | while IFS= read -r sub; do
        git submodule update --init -- "$sub"
    done
fi

if [ "$do_hooks" = true ]; then
    hooks=$(git config --get core.hooksPath || true)
    if [ -d .githooks ]; then
        if [ -z "$hooks" ] || [ "$hooks" = .githooks ]; then
            git config core.hooksPath .githooks
        else
            echo "warning: core.hooksPath is '$hooks', .githooks/ is not used" >&2
        fi
    elif [ "$hooks" = .githooks ]; then
        git config --unset core.hooksPath
    fi
fi

if [ "$do_skills" = true ] && [ "$nested" = false ]; then
    for link in .claude/skills/*; do   # remove the links that an earlier version of this script made
        if [ -L "$link" ]; then rm -f "$link"; fi
    done
    for skill in */.claude/skills/*/; do
        [ -f "${skill}SKILL.md" ] || continue
        target=".claude/skills/$(basename "$skill")"
        mkdir -p "$target"
        cmp -s "${skill}SKILL.md" "$target/SKILL.md" || cp "${skill}SKILL.md" "$target/SKILL.md"
    done
fi

git submodule status | sed -n 's/^[ +U][0-9a-f]* \(.*\) (.*)$/\1/p' | while IFS= read -r sub; do
    if [ -f "$sub/setup.sh" ]; then
        sh "$sub/setup.sh" --nested "$@"
    else
        echo "note: $sub has no setup.sh" >&2
    fi
done
