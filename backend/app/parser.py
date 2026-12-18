import re
from datetime import datetime
from typing import Optional

# Descreve como é uma linha do log do Nginx (formato "combined")
PADRAO = re.compile(
    r'(?P<ip>\S+) \S+ \S+ \[(?P<data>[^\]]+)\] '
    r'"(?P<metodo>\S+) (?P<caminho>\S+) (?P<protocolo>[^"]+)" '
    r'(?P<status>\d{3}) (?P<tamanho>\d+|-) '
    r'"(?P<referer>[^"]*)" "(?P<user_agent>[^"]*)"'
)


def parsear_linha(linha: str) -> Optional[dict]:
    """Transforma uma linha do log em um dicionário. Retorna None se a linha for inválida."""
    encontrou = PADRAO.match(linha.strip())
    if not encontrou:
        return None

    d = encontrou.groupdict()
    return {
        "ip": d["ip"],
        "horario": datetime.strptime(d["data"], "%d/%b/%Y:%H:%M:%S %z"),
        "metodo": d["metodo"],
        "caminho": d["caminho"],
        "status": int(d["status"]),
        "tamanho": 0 if d["tamanho"] == "-" else int(d["tamanho"]),
        "referer": d["referer"],
        "user_agent": d["user_agent"],
    }


def ler_log(caminho_arquivo: str) -> list:
    """Lê o arquivo inteiro e devolve a lista de registros válidos."""
    registros = []
    with open(caminho_arquivo, encoding="utf-8") as arquivo:
        for linha in arquivo:
            registro = parsear_linha(linha)
            if registro:
                registros.append(registro)
    return registros