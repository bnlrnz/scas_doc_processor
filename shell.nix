{ pkgs ? import <nixpkgs> {} }:
pkgs.mkShell {
  buildInputs = [
    pkgs.python314
    pkgs.python314Packages.ipdb
    pkgs.python314Packages.pytest
    pkgs.pandoc
    pkgs.libreoffice
    pkgs.jre
  ];
  shellHook = ''
  '';
}
