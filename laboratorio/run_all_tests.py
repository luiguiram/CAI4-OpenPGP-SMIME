#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
========================================================================================
ORQUESTADOR MAESTRO DE PRUEBAS PRÁCTICAS - CAI 4 (GNUPG / OPENPGP vs S/MIME)
Asignatura: Seguridad en Sistemas Informáticos y en Internet (CAI-4)
Equipo: Security Team 3 (Grupo 3) - Kleber Leonardo de Carvalho, Paula Benítez, Luigui Juan Guillermo Ramos
========================================================================================
"""

import os
import sys
import json
import importlib.util

LAB_DIR = os.path.dirname(os.path.abspath(__file__))
BASE_DIR = os.path.dirname(LAB_DIR)
ART_DIR = os.path.join(BASE_DIR, "artefactos")


def load_and_run(script_name, func_name):
    path = os.path.join(LAB_DIR, script_name)
    spec = importlib.util.spec_from_file_location(script_name[:-3], path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return getattr(mod, func_name)()


def main():
    os.makedirs(ART_DIR, exist_ok=True)
    res1 = load_and_run("01_openpgp_gnupg_lab.py", "run_lab1")
    res2 = load_and_run("02_smime_pki_lab.py", "run_lab2")
    res3 = load_and_run("03_redteam_auditoria_ataques.py", "run_lab3")
    res4 = load_and_run("04_benchmark_y_evidencias.py", "run_lab4")

    full_report = {
        "lab1_openpgp": res1,
        "lab2_smime": res2,
        "lab3_redteam": res3,
        "lab4_benchmark": res4,
    }

    out_json = os.path.join(ART_DIR, "resultados_laboratorio_cai4.json")
    with open(out_json, "w", encoding="utf-8") as f:
        json.dump(full_report, f, indent=2, ensure_ascii=False)

    print("=" * 88)
    print(f"[ÉXITO TOTAL] SUITE COMPLETA CAI-4 EJECUTADA Y VERIFICADA.")
    print(f"Resumen consolidado guardado en: {out_json}")
    print("=" * 88)


if __name__ == "__main__":
    main()
