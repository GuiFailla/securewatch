from datetime import datetime

from sqlalchemy import Column, DateTime, Integer, String, Text

from app.banco import Base


class Alerta(Base):
    __tablename__ = "alertas"

    id = Column(Integer, primary_key=True, index=True)
    tipo = Column(String, index=True)
    gravidade = Column(String, index=True)
    ip = Column(String, index=True)
    descricao = Column(String)
    quantidade = Column(Integer)
    inicio = Column(DateTime)
    fim = Column(DateTime)
    criado_em = Column(DateTime, default=datetime.now)
    explicacao_ia = Column(Text, nullable=True)