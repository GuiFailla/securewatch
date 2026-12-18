from datetime import datetime

from pydantic import BaseModel, ConfigDict


class AlertaSaida(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    tipo: str
    gravidade: str
    ip: str
    descricao: str
    quantidade: int
    inicio: datetime
    fim: datetime