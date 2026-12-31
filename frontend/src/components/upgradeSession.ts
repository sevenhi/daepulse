import { manual, reason, RequestFailure, status, submit, terminal, type Action, type Files, type Status } from './upgradeFlow';

export type View = { state?: Status; job: string; busy: boolean; unknown: boolean; message: string };
const key = 'daepulse.pending-operation';
export const initial: View = { job:'', busy:false, unknown:false, message:'' };

// One instance at the application root. Only an opaque ID or conflict marker is
// persisted. Cross-tab messages are invalidations, never state transitions.
export class UpgradeSession {
  view = initial;
  private sequence = 0;
  private pending = '';
  private submitting = false;
  private conflict = false;
  private listeners = new Set<() => void>();
  notify = () => {};
  constructor(private storage: Pick<Storage,'getItem'|'setItem'|'removeItem'>,
    private read = status, private timeout?: number) {
    const id = storage.getItem(key);
    if (id === 'conflict') {
      this.conflict = true;
      this.update({unknown:true});
    } else if (id && /^[0-9a-f]{32}$/.test(id)) this.remember(id);
  }
  subscribe = (fn:()=>void) => { this.listeners.add(fn); return () => {this.listeners.delete(fn);}; };
  snapshot = () => this.view;
  private update(change: Partial<View>) {
    this.view = {...this.view,...change};
    this.listeners.forEach(fn => fn());
  }
  private remember = (id:string) => {
    this.sequence++;
    this.storage.setItem(key,id);
    this.pending = id;
    this.update({job:id,unknown:true});
  };
  private observe(s:Status, seq:number) {
    if (this.view.state?.phase === manual) return;
    if (s.phase === manual) {
      this.sequence++;
      this.update({state:s,job:s.job_id,busy:false,unknown:false,message:''});
      this.notify();
      return;
    }
    if (seq !== this.sequence) return;
    if (this.conflict) {
      if (!s.job_id || s.phase === 'idle' || s.phase === 'unknown') return;

      this.conflict = false;
      this.remember(s.job_id);
    } else if (s.job_id && s.job_id !== this.pending && !terminal(s.phase) && s.phase !== 'idle' && s.phase !== 'unknown') {
      this.remember(s.job_id);
    }
    if (this.pending) {
      if (s.job_id !== this.pending || s.phase === 'idle' || s.phase === 'unknown') return;
      if (terminal(s.phase)) {
        this.storage.removeItem(key);
        this.pending = '';
        this.sequence++;
        this.notify();
      }

    }
    this.update({state:s,job:s.job_id,unknown:false,message:''});
  }
  private async query(seq:number, signal:AbortSignal) {
    const global = await this.read('',signal);
    this.observe(global,seq);
    if (seq === this.sequence && this.pending && global.job_id !== this.pending &&
        (global.phase === 'idle' || terminal(global.phase))) {
      this.observe(await this.read(this.pending,signal),seq);
    }
  }
  refresh = async () => {
    if (this.view.state?.phase === manual) return;
    const seq = ++this.sequence;
    try {
      await this.query(seq,AbortSignal.timeout(10000));
    } catch {
      if (seq === this.sequence) this.update({unknown:!!this.pending, message:'状态读取失败，请重新查询。'});
    }
  };
  get locked() { return this.conflict || this.submitting || !!this.pending || this.view.busy || !!reason(this.view.state); }
  run = async (action:Action,target:string,files:Files,confirm:()=>boolean) => {
    if (this.locked) return;
    this.submitting = true;
    this.sequence++;
    this.update({busy:true,message:''});
    try {
      const accepted = await submit(action,target,files,confirm,id=>{
        if (this.pending || this.view.state?.phase === manual) throw new RequestFailure('prepare',409);
        this.remember(id);
      },this.timeout);
      if (accepted && this.pending === accepted) this.update({unknown:false,message:'任务已受理，正在查询结果。'});
    } catch (error) {
      if (error instanceof RequestFailure && [409,423].includes(error.code)) {
        // A rejected submission may belong to another active job. Only
        // authoritative status can identify it. Never broadcast a token.
        this.sequence++;
        this.pending = '';
        this.storage.setItem(key,'conflict');
        this.conflict = true;
        this.update({job:'',unknown:true,message:'服务端已有任务，正在核实状态。'});
        this.notify();
        await this.refresh();
      } else if (!this.pending) {
        this.update({message:'确认请求未完成，尚未发送执行请求。'});
      } else {
        this.update({unknown:true});
      }
    } finally {
      this.submitting=false;
      this.update({busy:false});
      if (this.pending) this.notify();
    }
  };
  // Called on mount, on network recovery and after submission. No POST here.
  follow = async (signal:AbortSignal, now=()=>performance.now(), sleep=(ms:number)=>new Promise<void>(r=>setTimeout(r,ms))) => {
    const end=now()+60000;
    let delay=1000;
    const id=this.pending;
    while (id && id===this.pending && !signal.aborted && this.view.state?.phase!==manual) {
      if (now()>=end) { this.update({unknown:true}); return; }
      await sleep(Math.min(delay,end-now()));
      if (signal.aborted || this.pending!==id || now()>=end) break;
      const seq=++this.sequence;
      try {
        await this.query(seq,AbortSignal.any([signal,AbortSignal.timeout(Math.max(1,Math.ceil(end-now())))]));
        if (signal.aborted) return;
        delay=1000;
      } catch { delay=Math.min(4000,delay*2); }
    }
    if (!signal.aborted && id && id===this.pending && this.view.state?.phase!==manual) this.update({unknown:true});
  };
}
