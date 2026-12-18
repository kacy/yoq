id: nj8usqhaks6kkewaj3pbp0arfh4281me25bl7tf9das1vbqv
name: sqlite
main: sqlite.zig
license: MIT
description: Thin SQLite wrapper
c_include_dirs:
  - c
c_source_files:
  - c/workaround.c
dependencies:
- src: http https://sqlite.org/2026/sqlite-amalgamation-3550000.zip sha256-c3408626159420e3096ff78825648787eb92e3e1250ecbae1ea096cfeb1fd782
  license: blessing
  c_include_dirs:
    - sqlite-amalgamation-3550000
  c_source_files:
    - sqlite-amalgamation-3550000/sqlite3.c
