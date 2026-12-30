# tmux Console Cheat Sheet

The operator console runs in tmux using `/usr/local/lib/emp3r0r/tmux/.tmux.conf`. The prefix is **<kbd>Ctrl</kbd>+<kbd>x</kbd>** (<kbd>Ctrl</kbd>+<kbd>b</kbd> and <kbd>Ctrl</kbd>+<kbd>z</kbd> are unbound). Press <kbd>Ctrl</kbd>+<kbd>x</kbd> <kbd>?</kbd> to list every live binding or <kbd>Ctrl</kbd>+<kbd>x</kbd> <kbd>:</kbd> for a raw tmux command.

## Essential bindings

| Keys | Action |
| :--- | :--- |
| <kbd>Ctrl</kbd>+<kbd>x</kbd> <kbd>c</kbd> / <kbd>&amp;</kbd> | New window / kill window |
| <kbd>Ctrl</kbd>+<kbd>x</kbd> <kbd>n</kbd> / <kbd>M-p</kbd> / <kbd>Tab</kbd> | Next / previous / last active window |
| <kbd>Ctrl</kbd>+<kbd>x</kbd> <kbd>1</kbd>..<kbd>9</kbd> / <kbd>w</kbd> | Jump to window by number / window tree |
| <kbd>Ctrl</kbd>+<kbd>x</kbd> <kbd>_</kbd> / <kbd>-</kbd> | Split top-bottom / left-right (`"` and `%` also work) |
| <kbd>Ctrl</kbd>+<kbd>x</kbd> <kbd>h</kbd>/<kbd>j</kbd>/<kbd>k</kbd>/<kbd>l</kbd> | Move between panes (repeatable) |
| <kbd>Ctrl</kbd>+<kbd>x</kbd> <kbd>H</kbd>/<kbd>J</kbd>/<kbd>K</kbd>/<kbd>L</kbd> | Resize pane by 2 (repeatable) |
| <kbd>Ctrl</kbd>+<kbd>x</kbd> <kbd>&lt;</kbd> / <kbd>&gt;</kbd> | Swap pane with previous / next |
| <kbd>Ctrl</kbd>+<kbd>x</kbd> <kbd>z</kbd> / <kbd>x</kbd> | Zoom (toggle fullscreen) / kill pane |
| <kbd>Ctrl</kbd>+<kbd>x</kbd> <kbd>d</kbd> | Detach (`tmux attach -t emp3r0r` to reattach) |
| <kbd>Ctrl</kbd>+<kbd>x</kbd> <kbd>Ctrl</kbd>+<kbd>x</kbd> | Send a literal `Ctrl+x` to the pane |
| <kbd>Ctrl</kbd>+<kbd>l</kbd> | Clear screen and scrollback (no prefix) |

## Mouse, copy mode, and system clipboard

`mouse on` is enabled (10,000-line history), so a plain mouse drag copies into tmux's internal buffer rather than the OS clipboard.

- **Copy to OS clipboard**: hold <kbd>Shift</kbd> while dragging (<kbd>Alt</kbd>/<kbd>Option</kbd> in iTerm2/kitty) so your terminal handles selection directly, then paste with your terminal shortcut. Works identically inside `docker run -it`.
- **tmux copy mode (vi)**: enter with <kbd>Ctrl</kbd>+<kbd>x</kbd> <kbd>Enter</kbd>, <kbd>Ctrl</kbd>+<kbd>x</kbd> <kbd>[</kbd>, or the mouse wheel. Move with `h/j/k/l`, `H`/`L` (line start/end), `g`/`G` (scrollback start/end), `/` search; press `v`/`V`/`Ctrl+v` to select, `y` or `Enter` to copy and exit, `q`/`Esc` to cancel.
- **Paste buffers**: <kbd>Ctrl</kbd>+<kbd>x</kbd> <kbd>p</kbd> (or <kbd>]</kbd>) pastes the latest buffer, <kbd>P</kbd> chooses a buffer, <kbd>b</kbd> lists buffers, and <kbd>Ctrl</kbd>+<kbd>x</kbd> <kbd>:</kbd> `delete-buffer` deletes the latest buffer.

## Differences from stock tmux

- Prefix is <kbd>Ctrl</kbd>+<kbd>x</kbd>; <kbd>Ctrl</kbd>+<kbd>b</kbd> and <kbd>Ctrl</kbd>+<kbd>z</kbd> are unbound.
- <kbd>p</kbd> pastes instead of previous-window (use <kbd>M-p</kbd> or <kbd>PPage</kbd>), <kbd>-</kbd> splits horizontally instead of deleting a buffer, <kbd>Tab</kbd> is last-window (instead of <kbd>l</kbd>), and <kbd>&lt;</kbd>/<kbd>&gt;</kbd> swap panes.
- Reload an edited config with `tmux source-file /usr/local/lib/emp3r0r/tmux/.tmux.conf` (<kbd>Ctrl</kbd>+<kbd>x</kbd> <kbd>r</kbd> sources `~/.tmux.conf`, which the container does not create).
