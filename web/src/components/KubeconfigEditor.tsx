import { useId, useState, type CSSProperties } from 'react';
import { Eye, EyeOff, Plus, Trash2, X } from 'lucide-react';
import type { KubeConfigObject, KubeJsonValue } from '../types';
import { Field } from './ui';

function isObj(v: KubeJsonValue | undefined): v is KubeConfigObject {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

function arrOf(v: KubeJsonValue | undefined): KubeJsonValue[] {
  return Array.isArray(v) ? v : [];
}

function strOf(v: KubeJsonValue | undefined): string {
  return typeof v === 'string' ? v : typeof v === 'number' ? String(v) : '';
}

function setKey(obj: KubeConfigObject, key: string, value: KubeJsonValue): KubeConfigObject {
  return { ...obj, [key]: value };
}

function delKey(obj: KubeConfigObject, key: string): KubeConfigObject {
  const next = { ...obj };
  delete next[key];
  return next;
}

function uniqueName(existing: string[], base: string): string {
  const used = new Set(existing.filter(Boolean));
  let n = 1;
  while (used.has(`${base}-${n}`)) n += 1;
  return `${base}-${n}`;
}

function replaceAt(root: KubeConfigObject, key: string, index: number, item: KubeJsonValue): KubeConfigObject {
  return setKey(
    root,
    key,
    arrOf(root[key]).map((it, i) => (i === index ? item : it)),
  );
}

function isSecretKey(key: string): boolean {
  const lower = key.toLowerCase();
  if (!lower) return false;
  if (lower === 'token' || lower === 'password' || lower === 'client-key-data') return true;
  if (lower.includes('token') && !lower.includes('file')) return true;
  if (lower.includes('password') || lower.endsWith('-secret') || lower === 'secret') return true;
  if (lower.includes('private-key')) return true;
  return false;
}

function isLongField(key: string, value: string): boolean {
  const lower = key.toLowerCase();
  if (lower.endsWith('-data') || lower.includes('certificate') || lower.includes('ca-data')) return true;
  return value.includes('\n') || value.length > 80;
}

interface SecretInputProps {
  value: string;
  onChange: (value: string) => void;
  disabled?: boolean;
  ariaLabel: string;
  multiline?: boolean;
}

function SecretInput({ value, onChange, disabled, ariaLabel, multiline }: SecretInputProps) {
  const [show, setShow] = useState(false);
  return (
    <div className="kube-secret-input">
      {multiline ? (
        <textarea
          className="input mono kube-secret-textarea"
          rows={3}
          value={value}
          disabled={disabled}
          aria-label={ariaLabel}
          spellCheck={false}
          style={show ? undefined : ({ WebkitTextSecurity: 'disc' } as CSSProperties)}
          onChange={(e) => onChange(e.target.value)}
        />
      ) : (
        <input
          className="input mono"
          type={show ? 'text' : 'password'}
          value={value}
          disabled={disabled}
          aria-label={ariaLabel}
          autoComplete="off"
          spellCheck={false}
          onChange={(e) => onChange(e.target.value)}
        />
      )}
      <button
        type="button"
        className="icon-btn kube-secret-toggle"
        aria-label={show ? `隐藏 ${ariaLabel}` : `显示 ${ariaLabel}`}
        title={show ? '隐藏内容' : '显示内容'}
        disabled={disabled}
        onClick={() => setShow((s) => !s)}
      >
        {show ? <EyeOff size={14} /> : <Eye size={14} />}
      </button>
    </div>
  );
}

interface AddFieldProps {
  obj: KubeConfigObject;
  onAdd: (key: string, value: KubeJsonValue) => void;
}

function AddFieldControl({ obj, onAdd }: AddFieldProps) {
  const [adding, setAdding] = useState(false);
  const [key, setKey] = useState('');
  const [type, setType] = useState<'string' | 'boolean' | 'number' | 'object' | 'array'>('string');
  const [err, setErr] = useState('');

  if (!adding) {
    return (
      <button type="button" className="btn btn-secondary btn-sm kube-add-field-btn" onClick={() => setAdding(true)}>
        <Plus size={13} /> 添加字段
      </button>
    );
  }
  const submit = () => {
    const k = key.trim();
    if (!k) {
      setErr('请输入字段名');
      return;
    }
    if (Object.prototype.hasOwnProperty.call(obj, k)) {
      setErr('字段已存在');
      return;
    }
    const val: KubeJsonValue =
      type === 'string' ? '' : type === 'boolean' ? false : type === 'number' ? 0 : type === 'object' ? {} : [];
    onAdd(k, val);
    setKey('');
    setType('string');
    setErr('');
    setAdding(false);
  };
  return (
    <div className="kube-field-add-row">
      <input
        className="input"
        placeholder="字段名"
        aria-label="新字段名"
        value={key}
        autoFocus
        onChange={(e) => {
          setKey(e.target.value);
          setErr('');
        }}
        onKeyDown={(e) => {
          if (e.key === 'Enter') {
            e.preventDefault();
            submit();
          }
        }}
      />
      <select
        className="input"
        aria-label="新字段类型"
        value={type}
        onChange={(e) => setType(e.target.value as typeof type)}
      >
        <option value="string">文本</option>
        <option value="boolean">布尔值</option>
        <option value="number">数字</option>
        <option value="object">JSON 对象</option>
        <option value="array">JSON 数组</option>
      </select>
      <button type="button" className="btn btn-primary btn-sm" onClick={submit}>
        添加
      </button>
      <button
        type="button"
        className="btn btn-secondary btn-sm"
        onClick={() => {
          setAdding(false);
          setKey('');
          setErr('');
        }}
      >
        取消
      </button>
      {err && <span className="kube-field-add-error">{err}</span>}
    </div>
  );
}

interface ObjectFieldsProps {
  value: KubeConfigObject;
  onChange: (next: KubeConfigObject) => void;
  disabled?: boolean;
  depth?: number;
  exclude?: string[];
}

function ObjectFieldsEditor({ value, onChange, disabled, depth = 0, exclude = [] }: ObjectFieldsProps) {
  const keys = Object.keys(value)
    .filter((k) => !exclude.includes(k))
    .sort();
  return (
    <div className="kube-json-object">
      {keys.map((key) => (
        <div className="kube-json-field" key={key} data-json-field={key}>
          <div className="kube-json-field-head">
            <code className="kube-json-key">{key}</code>
            {!disabled && (
              <button
                type="button"
                className="icon-btn kube-json-del"
                aria-label={`删除字段 ${key}`}
                title="删除字段"
                onClick={() => onChange(delKey(value, key))}
              >
                <X size={12} />
              </button>
            )}
          </div>
          <div className="kube-json-field-value">
            <JsonValueField
              fieldKey={key}
              value={value[key]}
              onChange={(v) => onChange(setKey(value, key, v))}
              disabled={disabled}
              depth={depth + 1}
            />
          </div>
        </div>
      ))}
      {!disabled && <AddFieldControl obj={value} onAdd={(k, v) => onChange(setKey(value, k, v))} />}
    </div>
  );
}

interface ArrayEditorProps {
  fieldKey: string;
  value: KubeJsonValue[];
  onChange: (next: KubeJsonValue[]) => void;
  disabled?: boolean;
  depth?: number;
}

function GenericArrayEditor({ fieldKey, value, onChange, disabled, depth = 0 }: ArrayEditorProps) {
  let defaultItem: KubeJsonValue = '';
  if (value.length > 0) {
    const first = value[0];
    if (Array.isArray(first)) defaultItem = [];
    else if (isObj(first)) defaultItem = {};
    else if (typeof first === 'boolean') defaultItem = false;
    else if (typeof first === 'number') defaultItem = 0;
    else if (first === null) defaultItem = null;
  }
  return (
    <div className="kube-json-array">
      {value.map((item, idx) => (
        <div className="kube-json-array-item" key={idx}>
          <div className="kube-json-array-head">
            <span className="mono">#{idx + 1}</span>
            {!disabled && (
              <button
                type="button"
                className="icon-btn kube-json-del"
                aria-label={`删除 ${fieldKey || '列表'} 第 ${idx + 1} 项`}
                title="删除该项"
                onClick={() => onChange(value.filter((_, i) => i !== idx))}
              >
                <X size={12} />
              </button>
            )}
          </div>
          <JsonValueField
            fieldKey=""
            value={item}
            onChange={(v) => onChange(value.map((it, i) => (i === idx ? v : it)))}
            disabled={disabled}
            depth={depth + 1}
          />
        </div>
      ))}
      {!disabled && (
        <button type="button" className="btn btn-secondary btn-sm" onClick={() => onChange([...value, defaultItem])}>
          <Plus size={13} /> 添加项
        </button>
      )}
    </div>
  );
}

interface JsonValueFieldProps {
  fieldKey: string;
  value: KubeJsonValue;
  onChange: (value: KubeJsonValue) => void;
  disabled?: boolean;
  depth?: number;
}

function JsonValueField({ fieldKey, value, onChange, disabled, depth = 0 }: JsonValueFieldProps) {
  if (typeof value === 'boolean') {
    return (
      <label className="kube-json-bool">
        <input
          type="checkbox"
          className="check-input"
          checked={value}
          disabled={disabled}
          aria-label={fieldKey || '布尔值'}
          onChange={(e) => onChange(e.target.checked)}
        />
        <span className="mono">{value ? 'true' : 'false'}</span>
      </label>
    );
  }
  if (typeof value === 'string') {
    if (isSecretKey(fieldKey)) {
      return (
        <SecretInput
          value={value}
          onChange={onChange}
          disabled={disabled}
          ariaLabel={fieldKey || '敏感值'}
          multiline={value.length > 80 || value.includes('\n')}
        />
      );
    }
    if (isLongField(fieldKey, value)) {
      const rows = Math.min(5, Math.max(2, Math.ceil((value.length || 1) / 90)));
      return (
        <textarea
          className="input mono"
          rows={rows}
          value={value}
          disabled={disabled}
          aria-label={fieldKey || '文本值'}
          spellCheck={false}
          onChange={(e) => onChange(e.target.value)}
        />
      );
    }
    return (
      <input
        className="input mono"
        value={value}
        disabled={disabled}
        aria-label={fieldKey || '文本值'}
        spellCheck={false}
        onChange={(e) => onChange(e.target.value)}
      />
    );
  }
  if (typeof value === 'number') {
    return (
      <input
        className="input mono"
        value={String(value)}
        disabled={disabled}
        aria-label={fieldKey || '数字值'}
        onChange={(e) => {
          const t = e.target.value;
          if (t.trim() === '') {
            onChange(t);
            return;
          }
          const n = Number(t);
          onChange(Number.isFinite(n) ? n : t);
        }}
      />
    );
  }
  if (value === null) {
    return (
      <input
        className="input mono"
        value=""
        placeholder="（空 / null）"
        disabled={disabled}
        aria-label={fieldKey || '空值'}
        onChange={(e) => onChange(e.target.value === '' ? null : e.target.value)}
      />
    );
  }
  if (Array.isArray(value)) {
    return (
      <GenericArrayEditor fieldKey={fieldKey} value={value} onChange={onChange} disabled={disabled} depth={depth} />
    );
  }
  return <ObjectFieldsEditor value={value} onChange={onChange} disabled={disabled} depth={depth} />;
}

interface ExtraFieldsProps {
  title: string;
  value: KubeConfigObject;
  exclude: string[];
  onChange: (next: KubeConfigObject) => void;
  disabled?: boolean;
  depth?: number;
}

function ExtraFieldsEditor({ title, value, exclude, onChange, disabled, depth = 1 }: ExtraFieldsProps) {
  const count = Object.keys(value).filter((k) => !exclude.includes(k)).length;
  return (
    <div className="kube-extra-fields">
      <div className="kube-extra-head">
        <span>
          {title}
          {count > 0 ? `（${count}）` : ''}
        </span>
      </div>
      {count === 0 && <div className="kube-extra-empty">无其他字段</div>}
      <ObjectFieldsEditor value={value} exclude={exclude} onChange={onChange} disabled={disabled} depth={depth} />
    </div>
  );
}

const CLUSTER_KEYS = ['name', 'cluster'];
const CLUSTER_INNER_KEYS = [
  'server',
  'tls-server-name',
  'insecure-skip-tls-verify',
  'proxy-url',
  'certificate-authority',
  'certificate-authority-data',
];
const CONTEXT_KEYS = ['name', 'context'];
const CONTEXT_INNER_KEYS = ['cluster', 'user', 'namespace'];
const USER_KEYS = ['name', 'user'];
const USER_INNER_KEYS = [
  'token',
  'tokenFile',
  'token-file',
  'username',
  'password',
  'client-certificate',
  'client-certificate-data',
  'client-key',
  'client-key-data',
];
const TOP_KEYS = ['apiVersion', 'kind', 'current-context', 'clusters', 'contexts', 'users'];

function removeKeyButton(label: string, disabled: boolean | undefined, onClick: () => void) {
  if (disabled) return null;
  return (
    <button type="button" className="btn btn-secondary btn-sm kube-config-remove" aria-label={label} title={label} onClick={onClick}>
      <Trash2 size={13} /> 删除
    </button>
  );
}

interface EditorProps {
  value: KubeConfigObject;
  onChange: (next: KubeConfigObject) => void;
  disabled?: boolean;
  format?: 'yaml' | 'json';
}

export function KubeconfigEditor({ value, onChange, disabled, format }: EditorProps) {
  const clusterListId = useId();
  const userListId = useId();
  const clusters = arrOf(value.clusters);
  const contexts = arrOf(value.contexts);
  const users = arrOf(value.users);
  const clusterNames = clusters.map((c) => (isObj(c) ? strOf(c.name) : ''));
  const contextNames = contexts.map((c) => (isObj(c) ? strOf(c.name) : ''));
  const userNames = users.map((u) => (isObj(u) ? strOf(u.name) : ''));
  const currentContext = strOf(value['current-context']);

  const addCluster = () => {
    const name = uniqueName(clusterNames, 'cluster');
    onChange(setKey(value, 'clusters', [...clusters, { name, cluster: {} }]));
  };

  const addContext = () => {
    const name = uniqueName(contextNames, 'context');
    const item: KubeConfigObject = {
      name,
      context: { cluster: clusterNames.find(Boolean) ?? '', user: userNames.find(Boolean) ?? '' },
    };
    let next = setKey(value, 'contexts', [...contexts, item]);
    if (!currentContext) next = setKey(next, 'current-context', name);
    onChange(next);
  };

  const addUser = () => {
    const name = uniqueName(userNames, 'user');
    onChange(setKey(value, 'users', [...users, { name, user: {} }]));
  };

  const renameContext = (idx: number, oldName: string, newName: string) => {
    const obj = isObj(contexts[idx]) ? contexts[idx] : {};
    let next = replaceAt(value, 'contexts', idx, setKey(obj, 'name', newName));
    if (currentContext === oldName) next = setKey(next, 'current-context', newName);
    onChange(next);
  };

  const removeContext = (idx: number) => {
    const removedName = isObj(contexts[idx]) ? strOf(contexts[idx].name) : '';
    const remaining = contexts.filter((_, i) => i !== idx);
    let next = setKey(value, 'contexts', remaining);
    if (currentContext === removedName) {
      const first = remaining.find(isObj);
      next = setKey(next, 'current-context', first ? strOf(first.name) : '');
    }
    onChange(next);
  };

  const renameCluster = (idx: number, oldName: string, newName: string) => {
    const obj = isObj(clusters[idx]) ? clusters[idx] : {};
    let next = replaceAt(value, 'clusters', idx, setKey(obj, 'name', newName));
    if (oldName && oldName !== newName) {
      const updatedContexts = arrOf(next.contexts).map((item) => {
        if (!isObj(item) || !isObj(item.context)) return item;
        if (strOf(item.context.cluster) !== oldName) return item;
        return setKey(item, 'context', setKey(item.context, 'cluster', newName));
      });
      next = setKey(next, 'contexts', updatedContexts);
    }
    onChange(next);
  };

  const renameUser = (idx: number, oldName: string, newName: string) => {
    const obj = isObj(users[idx]) ? users[idx] : {};
    let next = replaceAt(value, 'users', idx, setKey(obj, 'name', newName));
    if (oldName && oldName !== newName) {
      const updatedContexts = arrOf(next.contexts).map((item) => {
        if (!isObj(item) || !isObj(item.context)) return item;
        if (strOf(item.context.user) !== oldName) return item;
        return setKey(item, 'context', setKey(item.context, 'user', newName));
      });
      next = setKey(next, 'contexts', updatedContexts);
    }
    onChange(next);
  };

  const issues: string[] = [];
  contexts.forEach((item, idx) => {
    if (!isObj(item)) return;
    const ctx = isObj(item.context) ? item.context : {};
    const cluster = strOf(ctx.cluster);
    const user = strOf(ctx.user);
    const name = strOf(item.name) || `#${idx + 1}`;
    if (!cluster) issues.push(`上下文「${name}」缺少 cluster 引用`);
    else if (!clusterNames.includes(cluster)) issues.push(`上下文「${name}」引用的集群「${cluster}」不存在`);
    if (user && !userNames.includes(user)) issues.push(`上下文「${name}」引用的用户「${user}」不存在`);
  });
  if (contexts.length > 0 && (!currentContext || !contextNames.includes(currentContext))) {
    issues.push(currentContext ? `当前上下文「${currentContext}」不存在` : '请选择当前上下文（current-context）');
  }

  return (
    <div className="kube-config-editor">
      <div className="kube-config-secret-note">
        <span>
          以下为解密后的 kubeconfig 逐项内容（包含访问令牌、证书与私钥数据），仅在已解锁的主界面中显示；保存时会重新以 AES-256-GCM 加密存储，不写入活动日志，也不会提供给 MCP Agent。
          {format && (
            <>
              {' '}
              保存时保持原格式：<code className="mono">{format.toUpperCase()}</code>。
            </>
          )}
        </span>
      </div>

      <section className="kube-config-section">
        <div className="kube-config-section-head">
          <h3>基本信息</h3>
          <span>顶层字段与当前上下文</span>
        </div>
        <div className="kube-config-grid">
          <Field label="apiVersion">
            <input
              className="input mono"
              value={strOf(value.apiVersion)}
              placeholder="v1"
              disabled={disabled}
              aria-label="kubeconfig apiVersion"
              onChange={(e) => onChange(setKey(value, 'apiVersion', e.target.value))}
            />
          </Field>
          <Field label="kind">
            <input
              className="input mono"
              value={strOf(value.kind)}
              placeholder="Config"
              disabled={disabled}
              aria-label="kubeconfig kind"
              onChange={(e) => onChange(setKey(value, 'kind', e.target.value))}
            />
          </Field>
          <Field label="当前上下文（current-context）" hint="必须是下方 contexts 中的一项；重命名上下文时会自动同步更新。">
            <select
              className="input mono"
              value={currentContext}
              disabled={disabled || contextNames.length === 0}
              aria-label="kubeconfig current-context"
              onChange={(e) => onChange(setKey(value, 'current-context', e.target.value))}
            >
              {!contextNames.includes(currentContext) && (
                <option value={currentContext}>{currentContext ? `${currentContext}（不存在）` : '请选择当前上下文'}</option>
              )}
              {contextNames.map((name, idx) => (
                <option key={`${name}-${idx}`} value={name}>
                  {name}
                </option>
              ))}
            </select>
          </Field>
        </div>
        <ExtraFieldsEditor
          title="其他顶层字段"
          value={value}
          exclude={TOP_KEYS}
          onChange={onChange}
          disabled={disabled}
          depth={1}
        />
      </section>

      <section className="kube-config-section">
        <div className="kube-config-section-head">
          <h3>Clusters（集群，{clusters.length}）</h3>
          {!disabled && (
            <button type="button" className="btn btn-secondary btn-sm" onClick={addCluster} aria-label="添加集群">
              <Plus size={13} /> 添加集群
            </button>
          )}
        </div>
        {clusters.length === 0 && <div className="kube-config-empty">尚未配置集群</div>}
        {clusters.map((rawItem, idx) => {
          const item = isObj(rawItem) ? rawItem : {};
          const inner = isObj(item.cluster) ? item.cluster : {};
          const oldName = strOf(item.name);
          const setInner = (k: string, v: KubeJsonValue) => {
            onChange(replaceAt(value, 'clusters', idx, setKey(item, 'cluster', setKey(inner, k, v))));
          };
          const setItemField = (k: string, v: KubeJsonValue) => {
            onChange(replaceAt(value, 'clusters', idx, setKey(item, k, v)));
          };
          return (
            <article className="kube-config-item" key={idx} data-kube-section="clusters" data-kube-index={idx}>
              <header className="kube-config-item-head">
                <div>
                  <strong className="mono">集群 #{idx + 1}</strong>
                  <span className="kube-config-item-sub">{oldName || '未命名集群'}</span>
                </div>
                {removeKeyButton(`删除集群 #${idx + 1}`, disabled, () => {
                  onChange(setKey(value, 'clusters', clusters.filter((_, i) => i !== idx)));
                })}
              </header>
              <div className="kube-config-grid">
                <Field label="名称（name）">
                  <input
                    className="input mono"
                    value={oldName}
                    disabled={disabled}
                    aria-label={`集群 #${idx + 1} 名称`}
                    onChange={(e) => renameCluster(idx, oldName, e.target.value)}
                  />
                </Field>
                <Field label="集群地址（server）">
                  <input
                    className="input mono"
                    value={strOf(inner.server)}
                    placeholder="https://kubernetes.example:6443"
                    disabled={disabled}
                    aria-label={`集群 #${idx + 1} server`}
                    onChange={(e) => setInner('server', e.target.value)}
                  />
                </Field>
                <Field label="TLS 服务器名（tls-server-name）">
                  <input
                    className="input mono"
                    value={strOf(inner['tls-server-name'])}
                    disabled={disabled}
                    aria-label={`集群 #${idx + 1} tls-server-name`}
                    onChange={(e) => setInner('tls-server-name', e.target.value)}
                  />
                </Field>
                <Field label="跳过 TLS 校验（insecure-skip-tls-verify）">
                  <span className="kube-check-line">
                    <input
                      type="checkbox"
                      className="check-input"
                      checked={inner['insecure-skip-tls-verify'] === true}
                      disabled={disabled}
                      aria-label={`集群 #${idx + 1} insecure-skip-tls-verify`}
                      onChange={(e) => setInner('insecure-skip-tls-verify', e.target.checked)}
                    />
                    <span className="mono">{inner['insecure-skip-tls-verify'] === true ? 'true' : 'false'}</span>
                  </span>
                </Field>
                <Field label="代理 URL（proxy-url）">
                  <input
                    className="input mono"
                    value={strOf(inner['proxy-url'])}
                    disabled={disabled}
                    aria-label={`集群 #${idx + 1} proxy-url`}
                    onChange={(e) => setInner('proxy-url', e.target.value)}
                  />
                </Field>
                <Field label="CA 文件路径（certificate-authority）">
                  <input
                    className="input mono"
                    value={strOf(inner['certificate-authority'])}
                    disabled={disabled}
                    aria-label={`集群 #${idx + 1} certificate-authority`}
                    onChange={(e) => setInner('certificate-authority', e.target.value)}
                  />
                </Field>
                <Field label="CA 证书数据（certificate-authority-data）" className="span-2">
                  <textarea
                    className="input mono kube-config-textarea"
                    rows={3}
                    value={strOf(inner['certificate-authority-data'])}
                    disabled={disabled}
                    spellCheck={false}
                    aria-label={`集群 #${idx + 1} certificate-authority-data`}
                    onChange={(e) => setInner('certificate-authority-data', e.target.value)}
                  />
                </Field>
              </div>
              <ExtraFieldsEditor
                title="集群配置其他字段（cluster 对象）"
                value={inner}
                exclude={CLUSTER_INNER_KEYS}
                onChange={(nextInner) => onChange(replaceAt(value, 'clusters', idx, setKey(item, 'cluster', nextInner)))}
                disabled={disabled}
                depth={2}
              />
              <ExtraFieldsEditor
                title="集群条目其他字段"
                value={item}
                exclude={CLUSTER_KEYS}
                onChange={(nextItem) => onChange(replaceAt(value, 'clusters', idx, nextItem))}
                disabled={disabled}
                depth={2}
              />
            </article>
          );
        })}
      </section>

      <section className="kube-config-section">
        <div className="kube-config-section-head">
          <h3>Contexts（上下文，{contexts.length}）</h3>
          {!disabled && (
            <button type="button" className="btn btn-secondary btn-sm" onClick={addContext} aria-label="添加上下文">
              <Plus size={13} /> 添加上下文
            </button>
          )}
        </div>
        <datalist id={clusterListId}>
          {clusterNames.filter(Boolean).map((n) => (
            <option key={n} value={n} />
          ))}
        </datalist>
        <datalist id={userListId}>
          {userNames.filter(Boolean).map((n) => (
            <option key={n} value={n} />
          ))}
        </datalist>
        {contexts.length === 0 && <div className="kube-config-empty">尚未配置上下文</div>}
        {contexts.map((rawItem, idx) => {
          const item = isObj(rawItem) ? rawItem : {};
          const inner = isObj(item.context) ? item.context : {};
          const oldName = strOf(item.name);
          const setInner = (k: string, v: KubeJsonValue) => {
            onChange(replaceAt(value, 'contexts', idx, setKey(item, 'context', setKey(inner, k, v))));
          };
          return (
            <article className="kube-config-item" key={idx} data-kube-section="contexts" data-kube-index={idx}>
              <header className="kube-config-item-head">
                <div>
                  <strong className="mono">上下文 #{idx + 1}</strong>
                  <span className="kube-config-item-sub">{oldName || '未命名上下文'}</span>
                </div>
                {removeKeyButton(`删除上下文 #${idx + 1}`, disabled, () => removeContext(idx))}
              </header>
              <div className="kube-config-grid">
                <Field label="名称（name）">
                  <input
                    className="input mono"
                    value={oldName}
                    disabled={disabled}
                    aria-label={`上下文 #${idx + 1} 名称`}
                    onChange={(e) => renameContext(idx, oldName, e.target.value)}
                  />
                </Field>
                <Field label="集群引用（context.cluster）" hint="从 clusters 名称中选择，也可手工输入。">
                  <input
                    className="input mono"
                    list={clusterListId}
                    value={strOf(inner.cluster)}
                    disabled={disabled}
                    aria-label={`上下文 #${idx + 1} cluster`}
                    onChange={(e) => setInner('cluster', e.target.value)}
                  />
                </Field>
                <Field label="用户引用（context.user）" hint="从 users 名称中选择，也可手工输入或留空。">
                  <input
                    className="input mono"
                    list={userListId}
                    value={strOf(inner.user)}
                    disabled={disabled}
                    aria-label={`上下文 #${idx + 1} user`}
                    onChange={(e) => setInner('user', e.target.value)}
                  />
                </Field>
                <Field label="默认命名空间（context.namespace）">
                  <input
                    className="input mono"
                    value={strOf(inner.namespace)}
                    disabled={disabled}
                    aria-label={`上下文 #${idx + 1} namespace`}
                    onChange={(e) => setInner('namespace', e.target.value)}
                  />
                </Field>
              </div>
              <ExtraFieldsEditor
                title="上下文配置其他字段（context 对象）"
                value={inner}
                exclude={CONTEXT_INNER_KEYS}
                onChange={(nextInner) => onChange(replaceAt(value, 'contexts', idx, setKey(item, 'context', nextInner)))}
                disabled={disabled}
                depth={2}
              />
              <ExtraFieldsEditor
                title="上下文条目其他字段"
                value={item}
                exclude={CONTEXT_KEYS}
                onChange={(nextItem) => onChange(replaceAt(value, 'contexts', idx, nextItem))}
                disabled={disabled}
                depth={2}
              />
            </article>
          );
        })}
      </section>

      <section className="kube-config-section">
        <div className="kube-config-section-head">
          <h3>Users（用户，{users.length}）</h3>
          {!disabled && (
            <button type="button" className="btn btn-secondary btn-sm" onClick={addUser} aria-label="添加用户">
              <Plus size={13} /> 添加用户
            </button>
          )}
        </div>
        {users.length === 0 && <div className="kube-config-empty">尚未配置用户</div>}
        {users.map((rawItem, idx) => {
          const item = isObj(rawItem) ? rawItem : {};
          const inner = isObj(item.user) ? item.user : {};
          const oldName = strOf(item.name);
          const setInner = (k: string, v: KubeJsonValue) => {
            onChange(replaceAt(value, 'users', idx, setKey(item, 'user', setKey(inner, k, v))));
          };
          return (
            <article className="kube-config-item" key={idx} data-kube-section="users" data-kube-index={idx}>
              <header className="kube-config-item-head">
                <div>
                  <strong className="mono">用户 #{idx + 1}</strong>
                  <span className="kube-config-item-sub">{oldName || '未命名用户'}</span>
                </div>
                {removeKeyButton(`删除用户 #${idx + 1}`, disabled, () => {
                  onChange(setKey(value, 'users', users.filter((_, i) => i !== idx)));
                })}
              </header>
              <div className="kube-config-grid">
                <Field label="名称（name）">
                  <input
                    className="input mono"
                    value={oldName}
                    disabled={disabled}
                    aria-label={`用户 #${idx + 1} 名称`}
                    onChange={(e) => renameUser(idx, oldName, e.target.value)}
                  />
                </Field>
                <Field label="访问令牌（token）">
                  <SecretInput
                    value={strOf(inner.token)}
                    onChange={(v) => setInner('token', v)}
                    disabled={disabled}
                    ariaLabel={`用户 #${idx + 1} token`}
                  />
                </Field>
                <Field label="令牌文件（tokenFile）">
                  <input
                    className="input mono"
                    value={strOf(inner.tokenFile ?? inner['token-file'])}
                    disabled={disabled}
                    aria-label={`用户 #${idx + 1} tokenFile`}
                    onChange={(e) => setInner(inner.tokenFile != null || inner['token-file'] == null ? 'tokenFile' : 'token-file', e.target.value)}
                  />
                </Field>
                <Field label="用户名（username）">
                  <input
                    className="input mono"
                    value={strOf(inner.username)}
                    disabled={disabled}
                    aria-label={`用户 #${idx + 1} username`}
                    onChange={(e) => setInner('username', e.target.value)}
                  />
                </Field>
                <Field label="密码（password）">
                  <SecretInput
                    value={strOf(inner.password)}
                    onChange={(v) => setInner('password', v)}
                    disabled={disabled}
                    ariaLabel={`用户 #${idx + 1} password`}
                  />
                </Field>
                <Field label="客户端证书路径（client-certificate）">
                  <input
                    className="input mono"
                    value={strOf(inner['client-certificate'])}
                    disabled={disabled}
                    aria-label={`用户 #${idx + 1} client-certificate`}
                    onChange={(e) => setInner('client-certificate', e.target.value)}
                  />
                </Field>
                <Field label="客户端证书数据（client-certificate-data）" className="span-2">
                  <textarea
                    className="input mono kube-config-textarea"
                    rows={3}
                    value={strOf(inner['client-certificate-data'])}
                    disabled={disabled}
                    spellCheck={false}
                    aria-label={`用户 #${idx + 1} client-certificate-data`}
                    onChange={(e) => setInner('client-certificate-data', e.target.value)}
                  />
                </Field>
                <Field label="客户端私钥路径（client-key）">
                  <input
                    className="input mono"
                    value={strOf(inner['client-key'])}
                    disabled={disabled}
                    aria-label={`用户 #${idx + 1} client-key`}
                    onChange={(e) => setInner('client-key', e.target.value)}
                  />
                </Field>
                <Field label="客户端私钥数据（client-key-data）" className="span-2">
                  <SecretInput
                    value={strOf(inner['client-key-data'])}
                    onChange={(v) => setInner('client-key-data', v)}
                    disabled={disabled}
                    ariaLabel={`用户 #${idx + 1} client-key-data`}
                    multiline
                  />
                </Field>
              </div>
              <ExtraFieldsEditor
                title="用户配置其他字段（user 对象，如 exec / auth-provider）"
                value={inner}
                exclude={USER_INNER_KEYS}
                onChange={(nextInner) => onChange(replaceAt(value, 'users', idx, setKey(item, 'user', nextInner)))}
                disabled={disabled}
                depth={2}
              />
              <ExtraFieldsEditor
                title="用户条目其他字段"
                value={item}
                exclude={USER_KEYS}
                onChange={(nextItem) => onChange(replaceAt(value, 'users', idx, nextItem))}
                disabled={disabled}
                depth={2}
              />
            </article>
          );
        })}
      </section>

      {issues.length > 0 && (
        <div className="kube-config-issues" role="alert">
          <strong>配置引用检查：</strong>
          <ul>
            {issues.map((issue, i) => (
              <li key={i}>{issue}</li>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
}
