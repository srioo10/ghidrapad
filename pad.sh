#!/usr/bin/env bash
# ./pad.sh program     analyses it with Ghidra (once) and opens it for the iPad, without Ghidra's window
set -euo pipefail
[ $# -eq 1 ] && [ -f "$1" ] || { echo "usage: ./pad.sh program"; exit 1; }
here=$(cd "$(dirname "$(readlink -f "$0")")" && pwd); file=$(readlink -f "$1"); name=$(basename "$file")
for g in "${GHIDRA_HOME:-}" ~/.local/opt/ghidra_*_PUBLIC /opt/ghidra* ~/ghidra*; do [ -x "$g/support/analyzeHeadless" ] && ghidra=$g && break; done
[ -n "${ghidra:-}" ] || { echo "Ghidra isn't here. Set GHIDRA_HOME to its folder."; exit 1; }
[ -n "${JAVA_HOME:-}" ] || { for j in ~/.local/opt/jdk-*; do [ -x "$j/bin/javac" ] && export JAVA_HOME=$j; done; }; [ -z "${JAVA_HOME:-}" ] || export PATH=$JAVA_HOME/bin:$PATH
projects=${GHIDRAPAD_PROJECTS:-~/ghidra-projects}; mkdir -p "$projects"
run() { "$ghidra/support/analyzeHeadless" "$projects" ghidrapad "$@"; }
if [ ! -d "$projects/ghidrapad.rep" ] || ! run -process "$name" -noanalysis -readOnly 2>&1 | grep -q "REPORT: Processing"; then echo "analysing $name, the first time takes a while"; run -import "$file" > "$projects/analysis.log" 2>&1 || { tail -5 "$projects/analysis.log"; exit 1; }; fi
run -process "$name" -noanalysis -scriptPath "$here" -postScript GhidraPad.java 2>&1 | sed -un 's/^.*GhidraPad\.java> \(.*\) (GhidraScript).*$/\1/p; /ERROR\|error:/p'
