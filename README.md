# CC/CEE Networking Library

This datapack adds a small IPv4-style networking stack and command-line
programs to ComputerCraft. It uses the CEE mod to send packets over wired pins
or radios.

## Install with the datapack

1. Copy this entire folder into the world's `datapacks` directory:

   ```text
   <world>/datapacks/CC-CE-IPv4-Networking-Library/
   ```
   or clone it into the datapacks folder via Git.
   ```
   git clone https://github.com/VelonacepsCalyxEggs/CC-CE-IPv4-Networking-Library
   ```

2. Enable the datapack via /datapack enable
3. Restart existing CC computers.

## Install without a datapack

You can install the networking modules directly on a ComputerCraft computer.
This installs the `net.*` Lua modules only, it does not install the datapack's
programs. Make sure the ComputerCraft HTTP API is enabled on the server
and the server's firewall rules allowing raw.githubusercontent.com domain before using `wget`.

### Automatic install

Run these commands in the computer's shell to download and run the installer:

```text
wget https://raw.githubusercontent.com/VelonacepsCalyxEggs/CC-CE-IPv4-Networking-Library/master/install_net.lua install_net.lua
install_net.lua
```

The script downloads the modules from the repository's `master` branch into
`/net`. To install under a different directory, pass its path with `--dir`:

```text
install_net.lua --dir /mem
```

This installs the modules into `/mem/net` and rewrites their internal
`require("net.*")` calls to `require("mem.net.*")`. Use `--namespace` to
override the namespace if needed.

Use `--patch` to rewrite the requires in one existing Lua file. Specify the
target namespace with the same `--namespace` option:

```text
install_net.lua --patch ping.lua --namespace mem.net
```

The namespace must also match the shell's working directory when the program
runs. For example, if the modules are in `/mem/net` and the program runs with
`/mem` as its working directory, use `net`, not `mem.net`:

```text
install_net.lua --dir /mem --namespace net
install_net.lua --patch /mem/router.lua --namespace net
```

In this setup, `mem.net` would make `require` look for
`/mem/mem/net/ip.lua`. Use `mem.net` instead when the program runs with `/` as
its working directory. This is useful when you cannot fit the library in the
root drive, like with the computer module.

### Manual install

Create `/net`, then run one `wget` command for each module. For example:
You can install the networking modules directly on a ComputerCraft computer.
This installs the `net.*` Lua modules only; it does not install the datapack's
programs or other ROM files.

1. Copy the repository's
   `data/computercraft/lua/rom/modules/main/net/` folder to the computer's root
   filesystem, naming the destination `net`. You can transfer the files using
   your preferred ComputerCraft file-transfer method.

   The installed files should look like this:

   ```text
   /net/host.lua
   /net/stack.lua
   /net/iface.lua
   /net/ip.lua
   ...
   ```

   Copy the **contents** of the repository's `net` folder into `/net`; avoid
   nesting it as `/net/net/` xd.

## Contributing

Contributions are welcome. To set up a local development environment:

1. Install Git, a Minecraft Java Edition instance, ComputerCraft:Tweaked,
   Create Electro Energetics, and ComputerCraft: Computer Energetics.
2. Clone the repository directly into the world's `datapacks` folder:

   ```sh
   cd <world>/datapacks
   git clone https://github.com/VelonacepsCalyxEggs/CC-CE-IPv4-Networking-Library.git
   cd CC-CE-IPv4-Networking-Library
   ```

3. Open the cloned folder in an editor such as VS Code and install
   [LuaLS](https://luals.github.io/). The repository's `.luarc.json` configures
   LuaLS for Lua 5.2 and loads the included ComputerCraft, CEE, and library
   definitions.
4. Start the world or run `/reload` after editing datapack files.
5. Restart open ComputerCraft computers to reload their ROM.

## Acknowledgements

- [StellarSt0rm](https://codeberg.org/StellarSt0rm) - CC:CE types for LuaLS:
  [cc-ce-definitions](https://codeberg.org/StellarSt0rm/cc-definitions)
- [CelDaemon](https://github.com/CelDaemon) - CC types for LuaLS:
  [cc-definitions](https://github.com/CelDaemon/cc-definitions)
- HeyAlexis - CC:CE mod
- lordaret - CC:CE mod

## Requirements

- Minecraft with Computer Craft:Tweaked
- Create Electro Energetics
- Computer Craft: Computer Energetics 1.0.0+dadd938

## Known Limitations

- Programs that implement `stack:run` instead of using host cannot be used with network daemon (`netd.lua`), e.g. `router.lua` 
