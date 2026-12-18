import json
from datetime import datetime
from typing import Optional

from pydantic import BaseModel, ConfigDict, field_validator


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
    explicacao_ia: Optional[dict] = None

    @field_validator("explicacao_ia", mode="before")
    @classmethod
    def converter_json(cls, valor):
        if isinstance(valor, str):
            return json.loads(valor)
        return valor