import { useCallback, useEffect, useState } from 'react';
import { Bot, CheckCircle2, FlaskConical, RefreshCw, Save, ShieldCheck, Sparkles } from 'lucide-react';
import { api, ApiError } from '../api';
import type { AiConfig, AiTestResult } from '../types';
import { Alert, Field, PasswordInput, Spinner, Toggle, useToast } from '../components/ui';

function errorText(e: unknown, fallback: string): string {
  return e instanceof ApiError ? e.message : fallback;
}

export function AiPage() {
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
    <div className="page-stack">
      <div className="page-actions">
        <div className="page-actions-info">
          <strong>AI</strong> 兼容 OpenAI Chat Completions 接口
          {config && (
            <span className="page-actions-sub">
              {config.configured ? '已配置' : '未配置'} · {config.enabled ? '已启用' : '已关闭'} · 安全预审核
              {config.security_review_enabled ? '开启' : '关闭'}
            </span>
          )}
        </div>
        <div className="ai-page-actions">
          <button type="button" className="btn btn-secondary" onClick={() => void load()} disabled={loading || busy !== null}>
            <RefreshCw size={14} /> 重新加载
          </button>
          <button type="button" className="btn btn-secondary" onClick={() => void test()} disabled={busy !== null || loading}>
            {busy === 'test' ? <Spinner size={14} /> : <FlaskConical size={14} />} 保存并测试连接
          </button>
          <button type="button" className="btn btn-primary" onClick={() => void save()} disabled={busy !== null || loading}>
            {busy === 'save' ? <Spinner size={14} /> : <Save size={14} />} 保存配置
          </button>
        </div>
      </div>

      {loading ? (
        <div className="card ai-loading-card"><Spinner size={18} /> 正在加载大模型配置…</div>
      ) : (
        <div className="ai-layout">
          <div className="card">
            <div className="card-head">
              <div>
                <div className="card-title"><Bot size={17} /> 大模型连接配置</div>
                <div className="card-desc">支持 OpenAI / DeepSeek / 通义千问 / 本地 Ollama 等 OpenAI 兼容接口；请求地址为 <code>Base URL + /chat/completions</code>。</div>
              </div>
            </div>
            <div className="card-body form-sections">
              <div className="ai-toggle-grid">
                <Toggle
                  checked={enabled}
                  onChange={setEnabled}
                  label="启用大模型"
                  description="启用后可使用终端 AI 助手和安全预审核；关闭后保留配置但不向模型发起请求。"
                  disabled={busy !== null}
                />
                <Toggle
                  checked={securityReview}
                  onChange={setSecurityReview}
                  label="启用安全预审核"
                  description="对 MCP 授权请求、终端助手建议执行的命令进行 AI 安全预审核；AI 风险等级与结论参与自动授权过滤器决策，审核失败始终暂停自动授权；终端命令非 allow 结果会要求人工确认。"
                  disabled={busy !== null}
                />
              </div>
              <Field label="Base URL" hint="例如 https://api.openai.com/v1、https://api.deepseek.com/v1 或 http://127.0.0.1:11434/v1（末尾无需斜杠）">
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
              <Field label="模型名称" hint="填写服务端提供的模型 ID，例如 gpt-4o-mini、deepseek-chat、qwen-plus 或 llama3.1">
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
                    ? '保存后将清除已保存的 API Key。'
                    : config?.has_api_key
                      ? '已保存 API Key（加密存储）；留空保持不变，填写新值将覆盖。'
                      : '本地模型或无需鉴权的网关可留空。'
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
                <Field label="Temperature" hint="0–2，越低越稳定；建议安全审核使用 0–0.3">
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
                <div className="card-title"><ShieldCheck size={17} /> 能力与隐私边界</div>
                <div className="card-desc">大模型只接收完成审核/辅助所需的最小上下文；凭据不会发送给模型。</div>
              </div>
            </div>
            <div className="card-body ai-info-list">
              <div className="ai-info-item">
                <Sparkles size={15} />
                <div>
                  <strong>安全预审核调用</strong>
                  <p>MCP 授权请求会附带 AI 预审核结论（建议允许 / 需注意 / 建议阻止与原因）。AI 建议阻止或判定高风险会按高风险管理（需在自动授权规则中开启高风险开关才会自动批准），审核失败始终暂停自动授权；终端助手建议执行的命令在发送前也会先做 AI 预审核。</p>
                </div>
              </div>
              <div className="ai-info-item">
                <Bot size={15} />
                <div>
                  <strong>终端对话框辅助操作</strong>
                  <p>在「SSH 终端」页打开 AI 助手侧栏，可结合当前主机与最近终端输出对话；模型建议的命令代码块可一键插入或执行。</p>
                </div>
              </div>
              <div className="ai-info-item">
                <ShieldCheck size={15} />
                <div>
                  <strong>隐私与凭据</strong>
                  <p>API Key 使用保险库密钥加密保存，界面不回显；发送给模型的命令与终端摘录会脱敏常见密码、Token、私钥模式，终端对话内容不写入数据库。模型服务由你自行选择，请确认其数据政策。</p>
                </div>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
