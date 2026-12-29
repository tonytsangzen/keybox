import { Check, Network, WifiOff } from 'lucide-react';
import type { HostAddressInfo, HostInfo } from '../types';
import { Modal, cx } from './ui';

export function aliveHostAddresses(host: HostInfo): HostAddressInfo[] {
  return (host.addresses ?? []).filter((item) => item.probe.status === 'ok');
}

interface Props {
  host: HostInfo | null;
  onClose: () => void;
  onSelect: (address: string) => void;
  busy?: boolean;
}

export function HostAddressModal({ host, onClose, onSelect, busy = false }: Props) {
  const addresses = host?.addresses ?? [];
  return (
    <Modal
      open={Boolean(host)}
      title="选择连接地址"
      subtitle={host ? `${host.name} 有多个 IP 探测存活，请选择本次连接使用的地址` : undefined}
      icon={<Network size={20} />}
      onClose={onClose}
      width={520}
      dismissible={!busy}
    >
      {host && (
        <div className="host-address-list">
          {addresses.map((item) => {
            const alive = item.probe.status === 'ok';
            const failed = item.probe.status === 'failed';
            const routeText =
              item.route_mode === 'proxy'
                ? item.proxy
                  ? `代理 ${item.proxy.name}`
                  : '代理'
                : item.jump_source === 'direct' || item.route_mode === 'direct'
                  ? '直连'
                  : item.jump_host
                    ? `跳板 ${item.jump_host.name}`
                    : '';
            return (
              <button
                key={item.address}
                type="button"
                className={cx('host-address-option', alive && 'is-alive', failed && 'is-failed')}
                disabled={!alive || busy}
                onClick={() => onSelect(item.address)}
              >
                <span className={cx('host-address-icon', alive ? 'tone-moss' : failed ? 'tone-danger' : 'tone-muted')}>
                  {failed ? <WifiOff size={15} /> : <Network size={15} />}
                </span>
                <span className="host-address-main">
                  <span className="host-address-value mono">
                    {item.address}:{item.port ?? host.port}
                    {item.primary && <span className="host-address-tag">主地址</span>}
                  </span>
                  <span className="host-address-meta">
                    {alive
                      ? `${item.probe.via_proxy ? '经代理存活' : 'Ping 存活'} · ${item.probe.latency_ms ?? 0} ms`
                      : failed
                        ? `${item.probe.via_proxy ? '经代理探测失败' : 'Ping 探测失败'}：${item.probe.error || '无法连通'}`
                        : '尚未探测'}
                    {routeText ? ` · ${routeText}` : ''}
                  </span>
                </span>
                {alive && <Check size={16} className="host-address-pick" />}
              </button>
            );
          })}
          <div className="host-address-hint">仅 Ping 存活的地址可选择；探测失败或未探测的地址需重新检测后再使用。</div>
        </div>
      )}
    </Modal>
  );
}
