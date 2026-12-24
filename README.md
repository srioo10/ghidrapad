# ghidrapad

Ghidra stays on my laptop, the flow graph is on my iPad, and the Pencil writes back.

```
./pad.sh crackme
on the iPad open http://192.168.1.13:8326 and type 482913
```

- **Pencil** draws on the graph. The ink sticks to its block, so it moves along when the graph changes.
- **Tap a block's title**, a variable or the function, and write a name by hand. The iPad turns it into text, `Next letter` becomes `next_letter`, and it's in Ghidra.
- **Tap a block** to see its lines in the C code. **Hold it** to write a comment, which shows up in the C too.
- **Fingers** move and zoom. **Fit** shows the whole function as a map, tap a spot to fly there.

Names, comments and ink are saved in the Ghidra project, so they're there when you open it on the laptop.

To use it with Ghidra's window open, add this folder in the Script Manager and run `GhidraPad.java`. I've only tested it through `pad.sh` so far.

## Good to know

It needs Ghidra 12.2 with Java 25. The graph of a function with 626 blocks opens in 0.2 s, its C takes about 6 s because that's how long the decompiler needs.

Only a device that typed the code gets in, and 8 wrong codes lock it. It's plain http, so use it on a Wi-Fi you trust.

`python3 tests/test.py` compiles a small program, changes things like the iPad does, starts Ghidra again and looks if they're still there.
