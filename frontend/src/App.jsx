import { Fragment, useEffect, useState } from "react";
import {
  Bar,
  BarChart,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import "./App.css";

const API = import.meta.env.VITE_API_URL || "http://127.0.0.1:8000";

const CORES = {
  critica: "#ef4444",
  alta: "#f97316",
  media: "#eab308",
  baixa: "#22c55e",
};
const NOMES_GRAVIDADE = { critica: "Críticos", alta: "Altos", media: "Médios" };
const NOMES_TIPO = {
  forca_bruta: "Força bruta",
  varredura: "Varredura",
  sql_injection: "SQL injection",
  path_traversal: "Path traversal",
};
const ESTILO_TOOLTIP = { background: "#1e293b", border: "1px solid #334155" };

function formatarHora(iso) {
  return new Date(iso).toLocaleString("pt-BR", {
    dateStyle: "short",
    timeStyle: "medium",
  });
}

function App() {
  const [alertas, setAlertas] = useState([]);
  const [resumo, setResumo] = useState({ total: 0, por_gravidade: {}, por_tipo: {} });
  const [filtro, setFiltro] = useState("todas");
  const [arquivo, setArquivo] = useState(null);
  const [carregando, setCarregando] = useState(false);
  const [mensagem, setMensagem] = useState("");
  const [aberto, setAberto] = useState(null);
  const [explicando, setExplicando] = useState(null);

  async function carregarDados() {
    try {
      const [resAlertas, resResumo] = await Promise.all([
        fetch(`${API}/alertas`),
        fetch(`${API}/resumo`),
      ]);
      setAlertas(await resAlertas.json());
      setResumo(await resResumo.json());
    } catch {
      setMensagem("Não foi possível conectar à API. O back-end está rodando?");
    }
  }

  useEffect(() => {
    carregarDados();
  }, []);

  async function enviarLog() {
    if (!arquivo) return;
    setCarregando(true);
    setMensagem("");
    const dados = new FormData();
    dados.append("arquivo", arquivo);
    try {
      const res = await fetch(`${API}/analisar`, { method: "POST", body: dados });
      const json = await res.json();
      if (!res.ok) throw new Error(json.detail || "Erro ao analisar o log");
      setMensagem(`${json.linhas_lidas} linhas lidas, ${json.alertas_gerados} alertas gerados.`);
      await carregarDados();
    } catch (e) {
      setMensagem(e.message);
    }
    setCarregando(false);
  }

  async function limpar() {
    await fetch(`${API}/alertas`, { method: "DELETE" });
    setMensagem("Alertas apagados.");
    setAberto(null);
    await carregarDados();
  }

  async function explicar(id) {
    setExplicando(id);
    setMensagem("");
    try {
      const res = await fetch(`${API}/alertas/${id}/explicar`, { method: "POST" });
      const json = await res.json();
      if (!res.ok) throw new Error(json.detail || "Erro ao gerar a explicação");
      await carregarDados();
      setAberto(id);
    } catch (e) {
      setMensagem(e.message);
    }
    setExplicando(null);
  }

  // Dados dos gráficos
  const eventosPorTipo = {};
  alertas.forEach((a) => {
    eventosPorTipo[a.tipo] = (eventosPorTipo[a.tipo] || 0) + a.quantidade;
  });
  const dadosTipo = Object.entries(eventosPorTipo).map(([tipo, eventos]) => ({
    nome: NOMES_TIPO[tipo] || tipo,
    eventos,
  }));
  const dadosGravidade = Object.entries(resumo.por_gravidade).map(([g, quantidade]) => ({
    nome: g,
    quantidade,
  }));

  const visiveis =
    filtro === "todas" ? alertas : alertas.filter((a) => a.gravidade === filtro);

  return (
    <div className="container">
      <h1>🛡️ SecureWatch</h1>
      <p className="subtitulo">Monitoramento de segurança a partir de logs do Nginx</p>

      <div className="painel upload">
        <input
          type="file"
          accept=".log,.txt"
          onChange={(e) => setArquivo(e.target.files[0])}
        />
        <button onClick={enviarLog} disabled={!arquivo || carregando}>
          {carregando ? "Analisando..." : "Analisar log"}
        </button>
        <button className="secundario" onClick={limpar}>
          Limpar alertas
        </button>
      </div>
      <p className="mensagem">{mensagem}</p>

      <div className="cards">
        <div className="painel card">
          <div className="numero">{resumo.total}</div>
          <div className="rotulo">Total de alertas</div>
        </div>
        {["critica", "alta", "media"].map((g) => (
          <div className="painel card" key={g}>
            <div className="numero" style={{ color: CORES[g] }}>
              {resumo.por_gravidade[g] || 0}
            </div>
            <div className="rotulo">{NOMES_GRAVIDADE[g]}</div>
          </div>
        ))}
      </div>

      <div className="graficos">
        <div className="painel">
          <h2>Eventos suspeitos por tipo de ataque</h2>
          <ResponsiveContainer width="100%" height={250}>
            <BarChart data={dadosTipo}>
              <XAxis dataKey="nome" stroke="#94a3b8" />
              <YAxis stroke="#94a3b8" />
              <Tooltip contentStyle={ESTILO_TOOLTIP} />
              <Bar dataKey="eventos" fill="#38bdf8" />
            </BarChart>
          </ResponsiveContainer>
        </div>
        <div className="painel">
          <h2>Alertas por gravidade</h2>
          <ResponsiveContainer width="100%" height={250}>
            <PieChart>
              <Pie
                data={dadosGravidade}
                dataKey="quantidade"
                nameKey="nome"
                innerRadius={55}
                outerRadius={90}
                label
              >
                {dadosGravidade.map((d) => (
                  <Cell key={d.nome} fill={CORES[d.nome]} />
                ))}
              </Pie>
              <Tooltip contentStyle={ESTILO_TOOLTIP} />
            </PieChart>
          </ResponsiveContainer>
        </div>
      </div>

      <div className="painel">
        <h2>Alertas</h2>
        <div className="filtros">
          {["todas", "critica", "alta", "media"].map((f) => (
            <button
              key={f}
              className={filtro === f ? "ativo" : "secundario"}
              onClick={() => setFiltro(f)}
            >
              {f === "todas" ? "Todas" : f}
            </button>
          ))}
        </div>

        {visiveis.length === 0 ? (
          <p className="vazio">Nenhum alerta. Envie um arquivo de log para analisar.</p>
        ) : (
          <div className="tabela-scroll">
            <table>
              <thead>
                <tr>
                  <th>Gravidade</th>
                  <th>Tipo</th>
                  <th>IP</th>
                  <th>Eventos</th>
                  <th>Período</th>
                  <th>Descrição</th>
                  <th>Análise</th>
                </tr>
              </thead>
              <tbody>
                {visiveis.map((a) => (
                  <Fragment key={a.id}>
                    <tr>
                      <td>
                        <span className={`badge ${a.gravidade}`}>{a.gravidade}</span>
                      </td>
                      <td>{NOMES_TIPO[a.tipo] || a.tipo}</td>
                      <td>{a.ip}</td>
                      <td>{a.quantidade}</td>
                      <td>
                        {formatarHora(a.inicio)} → {formatarHora(a.fim)}
                      </td>
                      <td>{a.descricao}</td>
                      <td>
                        {a.explicacao_ia ? (
                          <button
                            className="secundario"
                            onClick={() => setAberto(aberto === a.id ? null : a.id)}
                          >
                            {aberto === a.id ? "Ocultar" : "Ver análise"}
                          </button>
                        ) : (
                          <button
                            onClick={() => explicar(a.id)}
                            disabled={explicando === a.id}
                          >
                            {explicando === a.id ? "Analisando..." : "Explicar"}
                          </button>
                        )}
                      </td>
                    </tr>
                    {aberto === a.id && a.explicacao_ia && (
                      <tr>
                        <td colSpan={7} className="explicacao">
                          <p className="fonte">
                            {a.explicacao_ia.fonte === "ia"
                              ? "🤖 Gerado pela IA (Claude)"
                              : "📋 Explicação padrão (IA indisponível no momento)"}
                          </p>
                          <p>
                            <strong>O que aconteceu:</strong> {a.explicacao_ia.explicacao}
                          </p>
                          <p>
                            <strong>Impacto possível:</strong> {a.explicacao_ia.impacto}
                          </p>
                          <strong>O que fazer:</strong>
                          <ul>
                            {(a.explicacao_ia.recomendacoes || []).map((r, i) => (
                              <li key={i}>{r}</li>
                            ))}
                          </ul>
                          {a.explicacao_ia.fonte !== "ia" && (
                            <button
                              onClick={() => explicar(a.id)}
                              disabled={explicando === a.id}
                            >
                              {explicando === a.id ? "Analisando..." : "Tentar com IA"}
                            </button>
                          )}
                        </td>
                      </tr>
                    )}
                  </Fragment>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}

export default App;