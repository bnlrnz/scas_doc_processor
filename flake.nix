{
  description = "SCAS document processor: DOCX/ZIP to Markdown to SQLite";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs =
    { self, nixpkgs }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
      ];
      forAllSystems = f: nixpkgs.lib.genAttrs systems (system: f system nixpkgs.legacyPackages.${system});
    in
    {
      packages = forAllSystems (
        system: pkgs:
        let
          pkg = pkgs.stdenv.mkDerivation {
            pname = "scas-doc-processor";
            version = "0.1.0";
            src = self;

            nativeBuildInputs = [ pkgs.makeWrapper ];
            dontConfigure = true;
            dontBuild = true;

            installPhase = ''
              runHook preInstall

              mkdir -p $out/share/scas-doc-processor $out/bin
              install -m 0755 \
                text_extr.py \
                zip2database.py \
                zip2tables.py \
                zip2pyteststub.py \
                ais_extractor.py \
                nesas_report.py \
                ais_report_update.py \
                etsi_ingest.py \
                $out/share/scas-doc-processor/

              makeWrapper ${pkgs.python3}/bin/python3 $out/bin/zip2database \
                --add-flags "$out/share/scas-doc-processor/zip2database.py"

              runHook postInstall
            '';

            meta = with pkgs.lib; {
              description = "Convert 3GPP SCAS DOCX/ZIP bundles into the SCAS SQLite database";
              homepage = "https://github.com/bnlrnz/scas_doc_processor";
              mainProgram = "zip2database";
              platforms = systems;
            };
          };
        in
        {
          default = pkg;
          inherit pkg;

          # Runtime Python with pymupdf for ais_extractor.py /
          # ais_report_update.py / etsi_ingest.py (deployed via the hub's
          # aisReport job: ${pythonEnv}/bin/python3).  The default package's
          # plain python3 only covers zip2database.py.
          pythonEnv = pkgs.python314.withPackages (ps: [ ps.pymupdf ]);
        }
      );

      devShells = forAllSystems (
        system: pkgs:
        let
          python = pkgs.python314.withPackages (ps: [
            ps.ipdb
            ps.pytest
            ps.pymupdf
          ]);
        in
        {
          default = pkgs.mkShell {
            packages = [
              python
              pkgs.pandoc
              pkgs.libreoffice
            ];
            shellHook = ''
              echo "SCAS document processor development shell"
              echo "  Python: $(python --version 2>&1)"
              echo "  Convert one archive: ./zip2database.py -d 33511-h00.zip"
              echo "  Convert a directory: ./zip2database.py -f ."
            '';
          };
        }
      );

      formatter = forAllSystems (system: pkgs: pkgs.nixfmt);
    };
}
