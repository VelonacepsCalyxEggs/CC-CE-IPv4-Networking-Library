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

2. Start or reload the world.
3. Run `/reload` if the datapack was added while the world was running.
4. Restart existing CC computers.

## Install without a datapack

It is possible in theory, but the library was not designed to be used this way, partly because of how much space it would take on a computer and some API functions it adds, but it is planned to accomodate for this.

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
- Computer Craft: Computer Energetics 1.0.0+86f9ab3
