{ pkgs ? import <nixpkgs> {} }:
pkgs.mkShell {
  buildInputs = [
    pkgs.python312
    pkgs.python312Packages.ipdb
    pkgs.pandoc
    pkgs.jre
  ];
  shellHook = ''
  '';
}
