import { useCallback, useEffect, useState } from 'react';
import { Bot, CheckCircle2, FlaskConical, RefreshCw, Save, ShieldCheck } from 'lucide-react';
import { api, ApiError } from '../api';
import type { AiConfig, AiTestResult } from '../types';
import { Alert, Field, HelpTip, PasswordInput, Spinner, Toggle, useToast } from '../components/ui';

function errorText(e: unknown, fallback: string): string {
  return e instanceof ApiError ? e.message : fallback;
}

export function AiConfigPanel() {
  const toast = useToast();
  const [config, setConfig] = useState<AiConfig | null>(null);
  const [enabled, setEnabled] = useState(false);
  const [baseUrl, setBaseUrl] = useState('');
  const [model, setModel] = useState('');
  const [apiKey, setApiKey] = useState('');
  const [clearKey, setClearKey] = useState(false);
  const [temperature, setTemperature] = useState('0.2');
  const [timeoutSeconds, setTimeoutSeconds] = useState('60');
  const [securityReview, setSecurityReview] = useState(true);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState<'save' | 'test' | null>(null);
  const [error, setError] = useState('');
  const [testResult, setTestResult] = useState<AiTestResult | null>(null);
  const [testError, setTestError] = useState('');

  const applyConfig = useCallback((cfg: AiConfig) => {
    setConfig(cfg);
    setEnabled(cfg.enabled);
    setBaseUrl(cfg.base_url);
    setModel(cfg.model);
    setApiKey('');
    setClearKey(false);
    setTemperature(String(cfg.temperature));
    setTimeoutSeconds(String(cfg.timeout_seconds));
    setSecurityReview(cfg.security_review_enabled);
  }, []);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      applyConfig(await api.aiGetConfig());
      setError('');
    } catch (e) {
      setError(errorText(e, '无法加载大模型配置'));
    } finally {
      setLoading(false);
    }
  }, [applyConfig]);

  useEffect(() => {
    void load();
  }, [load]);

  const saveConfig = async (): Promise<AiConfig | null> => {
    const temp = Number(temperature);
    const timeout = Number(timeoutSeconds);
    if (!Number.isFinite(temp) || temp < 0 || temp > 2) {
      setError('Temperature 需为 0 到 2 之间的数字');
      return null;
    }
    if (!Number.isInteger(timeout) || timeout < 5 || timeout > 300) {
      setError('超时时间需为 5 到 300 的整数秒');
      return null;
    }
    const saved = await api.aiSaveConfig({
      enabled,
      base_url: baseUrl.trim(),
      model: model.trim(),
      ...(apiKey.trim() ? { api_key: apiKey.trim() } : {}),
      ...(clearKey ? { clear_api_key: true } : {}),
      temperature: temp,
      timeout_seconds: timeout,
      security_review_enabled: securityReview,
    });
    applyConfig(saved);
    return saved;
  };

  const save = async () => {
    if (busy) return;
    setBusy('save');
    setError('');
    setTestError('');
    try {
      await saveConfig();
      toast({ kind: 'success', title: '大模型配置已保存', message: enabled ? '已启用大模型与安全预审核' : '大模型配置已保存（当前未启用）' });
    } catch (e) {
      setError(errorText(e, '保存大模型配置失败'));
    } finally {
      setBusy(null);
    }
  };

  const test = async () => {
    if (busy) return;
    setBusy('test');
    setError('');
    setTestError('');
    setTestResult(null);
    try {
      await saveConfig();
      const res = await api.aiTestConnection();
      setTestResult(res);
      toast({
        kind: 'success',
        title: '模型连接成功',
        message: `${res.model} · ${res.latency_ms} ms · ${res.reply}`,
      });
    } catch (e) {
      const message = errorText(e, '模型连接测试失败');
      setTestError(message);
      toast({ kind: 'error', title: '模型连接失败', message });
    } finally {
      setBusy(null);
    }
  };

  return (
    <>
      {loading ? (
        <div className="card ai-loading-card"><Spinner size={18} /> 正在加载大模型配置…</div>
      ) : (
        <div className="ai-layout">
          <div className="card">
            <div className="card-head">
              <div>
                <div className="card-title">
                  <Bot size={17} /> 大模型配置
                  <HelpTip label="大模型配置说明">
                    支持 OpenAI / DeepSeek / 通义千问 / 本地 Ollama 等 OpenAI 兼容接口，请求地址为 <code>Base URL + /chat/completions</code>（非流式）。
                    <br />
                    非回环 Base URL 必须使用 HTTPS；仅 <code>127.0.0.1</code> / <code>localhost</code> / <code>[::1]</code> 允许明文 HTTP。
                  </HelpTip>
                </div>
                <div className="card-desc">
                  OpenAI 兼容接口
                  {config && (
                    <>
                      {' '}· {config.configured ? '已配置' : '未配置'} · {config.enabled ? '已启用' : '已关闭'} · 预审核
                      {config.security_review_enabled ? '开启' : '关闭'}
                    </>
                  )}
                </div>
              </div>
              <div className="ai-page-actions">
                <button type="button" className="btn btn-secondary btn-sm" onClick={() => void load()} disabled={loading || busy !== null}>
                  <RefreshCw size={14} /> 重新加载
                </button>
                <button type="button" className="btn btn-secondary btn-sm" onClick={() => void test()} disabled={busy !== null || loading}>
                  {busy === 'test' ? <Spinner size={14} /> : <FlaskConical size={14} />} 保存并测试连接
                </button>
                <button type="button" className="btn btn-primary btn-sm" onClick={() => void save()} disabled={busy !== null || loading}>
                  {busy === 'save' ? <Spinner size={14} /> : <Save size={14} />} 保存配置
                </button>
              </div>
            </div>
            <div className="card-body form-sections">
              <div className="ai-toggle-grid">
                <Toggle
                  checked={enabled}
                  onChange={setEnabled}
                  label="启用大模型"
                  description="终端助手与安全预审核总开关"
                  help="启用后可使用终端 AI 助手和安全预审核；关闭后保留配置，但不向模型发起任何请求。"
                  disabled={busy !== null}
                />
                <Toggle
                  checked={securityReview}
                  onChange={setSecurityReview}
                  label="启用安全预审核"
                  description="自动审核 MCP 请求与终端命令"
                  help={
                    <>
                      对 MCP 授权请求与终端助手命令进行 AI 安全预审核。AI 风险结论参与自动授权过滤器，审核失败始终暂停自动授权。
                      <br />
                      终端 AI 命令返回 <code>allow</code> 时自动批准并直接执行、不弹窗；关闭或跳过预审核时需逐条人工确认。
                    </>
                  }
                  disabled={busy !== null}
                />
              </div>
              <Field
                label="Base URL"
                hint="OpenAI 兼容接口地址"
                help={
                  <>
                    例如 <code>https://api.openai.com/v1</code>、<code>https://api.deepseek.com/v1</code> 或本机 <code>http://127.0.0.1:11434/v1</code>，末尾无需斜杠。
                    <br />
                    非回环地址必须使用 HTTPS；伪装成回环域名或带用户信息的 HTTP URL 会被拒绝。
                  </>
                }
              >
                <input
                  className="input mono"
                  value={baseUrl}
                  onChange={(e) => { setBaseUrl(e.target.value); if (error) setError(''); }}
                  placeholder="https://api.openai.com/v1"
                  maxLength={500}
                  spellCheck={false}
                  autoComplete="off"
                  disabled={busy !== null}
                  aria-label="大模型 Base URL"
                />
              </Field>
              <Field
                label="模型名称"
                hint="服务端提供的模型 ID"
                help="例如 gpt-4o-mini、deepseek-chat、qwen-plus 或 llama3.1。"
              >
                <input
                  className="input mono"
                  value={model}
                  onChange={(e) => { setModel(e.target.value); if (error) setError(''); }}
                  placeholder="gpt-4o-mini"
                  maxLength={120}
                  spellCheck={false}
                  autoComplete="off"
                  disabled={busy !== null}
                  aria-label="大模型名称"
                />
              </Field>
              <Field
                label="API Key"
                optional
                hint={
                  clearKey
                    ? '保存后清除'
                    : config?.has_api_key
                      ? '已加密保存，留空不变'
                      : '本地模型可留空'
                }
                help={
                  <>
                    API Key 使用保险库密钥加密保存，界面不回显。
                    <br />
                    已保存时留空保持不变，填写新值将覆盖，勾选可清除。本地模型或无需鉴权的网关可留空。
                  </>
                }
              >
                <PasswordInput
                  value={apiKey}
                  onChange={(v) => { setApiKey(v); setClearKey(false); }}
                  placeholder={config?.has_api_key ? '已保存 API Key，留空保持不变' : 'sk-...（可留空）'}
                  disabled={busy !== null}
                  autoComplete="off"
                  ariaLabel="大模型 API Key"
                />
                {config?.has_api_key && (
                  <label className="ai-clear-key">
                    <input
                      type="checkbox"
                      checked={clearKey}
                      onChange={(e) => { setClearKey(e.target.checked); if (e.target.checked) setApiKey(''); }}
                      disabled={busy !== null}
                    />
                    清除已保存的 API Key
                  </label>
                )}
              </Field>
              <div className="form-grid-2">
                <Field label="Temperature" hint="0–2" help="数值越低越稳定；安全审核建议使用 0–0.3。">
                  <input
                    className="input"
                    type="number"
                    min={0}
                    max={2}
                    step={0.1}
                    value={temperature}
                    onChange={(e) => setTemperature(e.target.value)}
                    disabled={busy !== null}
                    aria-label="Temperature"
                  />
                </Field>
                <Field label="请求超时（秒）" hint="5–300 秒">
                  <input
                    className="input"
                    type="number"
                    min={5}
                    max={300}
                    step={1}
                    value={timeoutSeconds}
                    onChange={(e) => setTimeoutSeconds(e.target.value)}
                    disabled={busy !== null}
                    aria-label="请求超时秒数"
                  />
                </Field>
              </div>
              {error && <Alert kind="error">{error}</Alert>}
              {testError && <Alert kind="error"><strong>连接测试失败：</strong>{testError}</Alert>}
              {testResult && (
                <Alert kind="success" action={<CheckCircle2 size={18} />}>
                  <strong>连接成功</strong> · 模型 <span className="mono">{testResult.model}</span> · {testResult.latency_ms} ms
                  <div className="ai-test-reply">模型回复：{testResult.reply}</div>
                </Alert>
              )}
            </div>
          </div>

          <div className="card ai-info-card">
            <div className="card-head">
              <div>
                <div className="card-title">
                  <ShieldCheck size={17} /> 安全与隐私
                  <HelpTip label="安全与隐私说明">
                    <strong>安全预审核</strong>
                    MCP 授权请求附带 AI 风险结论；按无风险只读 / 低风险写入 / 高风险分层决策，审核失败暂停自动授权。终端命令返回 allow 时自动执行，关闭预审核时需人工确认。
                    <br />
                    <strong>终端辅助</strong>
                    可结合当前主机 / Pod 对话，建议命令支持一键插入或执行。
                    <br />
                    <strong>凭据与数据</strong>
                    API Key 加密保存且不回显；非回环地址强制 HTTPS。命令与终端摘录发送前脱敏，对话不落库。请自行确认模型服务的数据政策。
                  </HelpTip>
                </div>
                <div className="card-desc">最小上下文，凭据不外发</div>
              </div>
            </div>
          </div>
        </div>
      )}
    </>
  );
}
