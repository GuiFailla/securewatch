from app.parser import ler_log
from app.regras import analisar

registros = ler_log("data/access.log")
alertas = analisar(registros)

print(f"{len(alertas)} alertas encontrados:\n")
for a in alertas:
    print(f"[{a['gravidade'].upper()}] {a['tipo']} | IP {a['ip']} | "
          f"{a['quantidade']} eventos | {a['inicio']:%H:%M:%S} - {a['fim']:%H:%M:%S}")
    print(f"   {a['descricao']}\n")