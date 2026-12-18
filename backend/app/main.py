from collections import Counter
from typing import List, Optional

from fastapi import Depends, FastAPI, File, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy.orm import Session

from app import modelos
from app.banco import Base, engine, get_db
from app.parser import parsear_linha
from app.regras import analisar
from app.schemas import AlertaSaida

Base.metadata.create_all(bind=engine)

app = FastAPI(title="SecureWatch")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173"],
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/")
def raiz():
    return {"status": "ok", "app": "SecureWatch"}


@app.post("/analisar")
async def analisar_log(arquivo: UploadFile = File(...), db: Session = Depends(get_db)):
    conteudo = (await arquivo.read()).decode("utf-8", errors="ignore")
    registros = [r for r in (parsear_linha(l) for l in conteudo.splitlines()) if r]
    if not registros:
        raise HTTPException(status_code=400,
                            detail="Nenhuma linha válida de log do Nginx foi encontrada")

    alertas = analisar(registros)
    for a in alertas:
        db.add(modelos.Alerta(**a))
    db.commit()
    return {"linhas_lidas": len(registros), "alertas_gerados": len(alertas)}


@app.get("/alertas", response_model=List[AlertaSaida])
def listar_alertas(
    gravidade: Optional[str] = None,
    tipo: Optional[str] = None,
    ip: Optional[str] = None,
    db: Session = Depends(get_db),
):
    consulta = db.query(modelos.Alerta)
    if gravidade:
        consulta = consulta.filter(modelos.Alerta.gravidade == gravidade)
    if tipo:
        consulta = consulta.filter(modelos.Alerta.tipo == tipo)
    if ip:
        consulta = consulta.filter(modelos.Alerta.ip == ip)
    return consulta.order_by(modelos.Alerta.inicio.desc()).all()


@app.get("/resumo")
def resumo(db: Session = Depends(get_db)):
    alertas = db.query(modelos.Alerta).all()
    return {
        "total": len(alertas),
        "por_gravidade": dict(Counter(a.gravidade for a in alertas)),
        "por_tipo": dict(Counter(a.tipo for a in alertas)),
    }


@app.delete("/alertas")
def limpar_alertas(db: Session = Depends(get_db)):
    apagados = db.query(modelos.Alerta).delete()
    db.commit()
    return {"apagados": apagados}