# save as agg_sig_multithread_demo.py and run: python agg_sig_multithread_demo.py
import threading
import time
from time import perf_counter
import random
import hashlib
import sys
import math
import os

# --- optional memory/psutil support ---
try:
    import psutil
    _PSUTIL = True
except Exception:
    _PSUTIL = False

try:
    import tracemalloc
    _TRACEMALLOC = True
except Exception:
    _TRACEMALLOC = False

# ---------- Parameters (from your original code) ----------
q = 18532395500947174450709383384936679868383424444311405679463280782405796233163977
g = 622288097498926496141095869268883999563096063592498055290461
N = 10  # number of users (can be reduced for faster demo)

l1 = pow(10,66)
l2 = pow(10,67)

# message (example)
m = 46695238499321305088763925547134075213191172396379432445555524980015676156491

# ---------- global aggregator state (shared) ----------
agg_state = {
    'n': 0,     # current number of signers
    'P1': 1,    # agg sig part 1
    'P2': 0,    # agg sig part 2
    'K': 1      # agg public key (product-like)
}
agg_lock = threading.Lock()

# communication / measurement counters (shared)
metrics = {
    'sign_times': [],       # per-sign time (wall)
    'sign_cpu_times': [],   # per-sign cpu time
    'verify_time': None,
    'comm_bytes': 0,        # cumulative bytes sent (approx)
    'start_wall': None,
    'end_wall': None,
    'start_cpu': None,
    'end_cpu': None
}

# ---------- generate users and network params ----------
# Each user: (id, secret x, public y, distance, energy, traffic)
U = []
for i in range(0, N):
    x = random.randrange(l1, l2, 1)
    y = pow(g, x, q)
    # simulated network parameters (normalized)
    distance = random.uniform(0.1, 100.0)  # lower is closer
    energy = random.uniform(0.1, 1.0)      # higher is better
    traffic = random.uniform(0.0, 1.0)     # lower is better
    U.append({
        'id': i,
        'x': x,
        'y': y,
        'distance': distance,
        'energy': energy,
        'traffic': traffic,
        'has_signed': False
    })

# helper: bytes estimate
def bytes_of_obj(obj):
    try:
        return sys.getsizeof(obj)
    except Exception:
        return 0

# ---------- cryptographic primitives (toy) ----------
def H_int(data_bytes):
    return int(hashlib.sha256(data_bytes).hexdigest(), 16)

def PERSSIG(m, x, y, N, g, q):
    h1 = H_int(str(m).encode())
    mn = (m * N) % q
    h2 = H_int(str(mn).encode())
    r = random.randrange(l1, l2, 1)
    p1 = pow(y, r, q)
    p2 = x * ((p1 * (h1 % (q-1)) - r * (h2 % (q-1))) % (q-1)) % (q-1)
    return p1, p2

def aggregate_pubkey_update(K, y, p1):
    # toy update: K = K * y^p1 mod q
    return (K * pow(y, p1, q)) % q

# ---------- SmartSelectUser ----------
def SmartSelectUser(current_id, users, agg_state):
    """
    Select next user based on composite score:
      score = w_distance*(1 - normalized_distance) + w_energy*(normalized_energy) + w_traffic*(1 - normalized_traffic)
    The function excludes users that already signed.
    """
    # weights (tunable)
    w_distance = 0.4
    w_energy = 0.4
    w_traffic = 0.2

    # build ranges for normalization
    distances = [u['distance'] for u in users]
    energies = [u['energy'] for u in users]
    traffics = [u['traffic'] for u in users]
    d_min, d_max = min(distances), max(distances)
    e_min, e_max = min(energies), max(energies)
    t_min, t_max = min(traffics), max(traffics)

    def normalize(v, vmin, vmax):
        if vmax - vmin == 0:
            return 0.5
        return (v - vmin) / (vmax - vmin)

    best_score = -1.0
    best_user = None
    for u in users:
        if u['has_signed']:
            continue
        # compute normalized values
        nd = 1.0 - normalize(u['distance'], d_min, d_max)  # closer -> larger
        ne = normalize(u['energy'], e_min, e_max)          # more energy -> larger
        nt = 1.0 - normalize(u['traffic'], t_min, t_max)   # less traffic -> larger
        score = w_distance * nd + w_energy * ne + w_traffic * nt
        # small randomness to avoid ties and create variability
        score = score + random.uniform(-0.01, 0.01)
        if score > best_score:
            best_score = score
            best_user = u
    return best_user  # returns the user dict or None

# ---------- Aggregation signature logic (threaded) ----------
def user_signing_thread(user):
    """
    Function executed by each thread representing a user.
    Users wait until they are selected (via shared selection process).
    When selected, they produce PERSSIG and update the shared agg_state.
    """
    global U, agg_state, metrics

    # loop until either this user signs or all N signed
    while True:
        with agg_lock:
            if U[user['id']]['has_signed']:
                # already signed (maybe selected earlier)
                return
            if agg_state['n'] >= N:
                return
            # check if it's this user's turn by re-evaluating SmartSelectUser behavior:
            # In our design, the orchestrator calls SmartSelectUser and then marks that user as 'selected'.
            # To keep thread simple, threads poll until either they get selected via a flag or all done.
        # Sleep briefly to avoid busy-wait
        time.sleep(0.01)

# We'll implement an orchestrator that selects next user and signals them to sign.

# create per-user condition/flags to tell them to sign
for u in U:
    u['selected_flag'] = threading.Event()

def orchestrator_and_sign(users, message, g, q):
    """
    Orchestrator loop: selects next user via SmartSelectUser and performs signing in a thread-safe way.
    This demo performs the signing on the orchestrator thread for clarity (workers could sign in their own threads).
    """
    global agg_state, metrics

    remaining = [u for u in users if not u['has_signed']]
    while agg_state['n'] < N and remaining:
        # choose next user
        current = SmartSelectUser(None, users, agg_state)
        if current is None:
            break
        uid = current['id']
        #print (uid)
        # mark selected (could signal a thread; here we perform signing directly to simplify)
        # measure before sign
        t0 = perf_counter()
        cpu0 = time.process_time()

        # create personal signature
        p1, p2 = PERSSIG(message, current['x'], current['y'], N, g, q)

        # update communication estimate: sending (n,P1,P2,K) to the user and receiving p1,p2 back
        comm_bytes = bytes_of_obj(agg_state['n']) + bytes_of_obj(agg_state['P1']) + bytes_of_obj(agg_state['P2']) + bytes_of_obj(agg_state['K'])
        comm_bytes += bytes_of_obj(p1) + bytes_of_obj(p2)
        metrics['comm_bytes'] += comm_bytes

        # safely update global aggregate
        with agg_lock:
            # verify current state (toy check) before updating
            if agg_state['n'] == 0:
                agg_state['P1'] = (agg_state['P1'] * p1) % q
                agg_state['P2'] = (agg_state['P2'] + p2 + 1) % (q - 1)
                agg_state['K'] = aggregate_pubkey_update(agg_state['K'], current['y'], p1)
                agg_state['n'] += 1
                users[uid]['has_signed'] = True
            else:
                # perform verification of previous partial signature (toy check)
                h1 = H_int(str(message).encode()) % (q - 1)
                mn = (message * N) % q
                h2 = H_int(str(mn).encode()) % (q - 1)
                left = (pow(agg_state['K'], h1, q) * pow(g, agg_state['n'], q)) % q
                right = (pow(g, agg_state['P2'], q) * pow(agg_state['P1'], h2, q)) % q
                if left == right:
                    agg_state['P1'] = (agg_state['P1'] * p1) % q
                    agg_state['P2'] = (agg_state['P2'] + p2 + 1) % (q - 1)
                    agg_state['K'] = aggregate_pubkey_update(agg_state['K'], current['y'], p1)
                    agg_state['n'] += 1
                    users[uid]['has_signed'] = True
                else:
                    # previous partial signature invalid — skip (in demo this rarely happens)
                    print(f"[WARN] Partial aggregate check failed before user {uid} signs. Skipping.")
        t1 = perf_counter()
        cpu1 = time.process_time()
        metrics['sign_times'].append(t1 - t0)
        metrics['sign_cpu_times'].append(cpu1 - cpu0)

        # update remaining list
        remaining = [u for u in users if not u['has_signed']]

    # final verification by aggregator
    vt0 = perf_counter()
    h1 = H_int(str(message).encode()) % (q - 1)
    mt = (message * N) % q
    h2 = H_int(str(mt).encode()) % (q - 1)
    final_ok = False
    if agg_state['n'] == N and (pow(agg_state['K'], h1, q) * pow(g, N, q) % q) == (pow(g, agg_state['P2'], q) * pow(agg_state['P1'], h2, q) % q):
        final_ok = True
    vt1 = perf_counter()
    metrics['verify_time'] = vt1 - vt0
    return final_ok

# ---------- utility to report memory & cpu usage ----------
def report_resource_usage():
    report = {}
    if _PSUTIL:
        proc = psutil.Process(os.getpid())
        mem = proc.memory_info().rss
        cpu_percent = psutil.cpu_percent(interval=0.1)
        report['memory_rss_Mbytes'] = mem /1024/1024
        report['cpu_percent'] = cpu_percent
        
    else:
        # fallback: use tracemalloc if available
        
        if _TRACEMALLOC:
            current, peak = tracemalloc.get_traced_memory()
            report['tracemalloc_current_bytes'] = current
            report['tracemalloc_peak_bytes'] = peak
        # process_time doesn't give RSS, but we report process_time delta already
    return report

# ---------- main demo ----------
def main_demo(num_users_to_use=N):
    global N, U, agg_state, metrics
    # allow adjusting N for quick runs
    N = num_users_to_use
    # trim U to N users for demo
    users = U[:N]

    # reset global state
    agg_state = {'n': 0, 'P1': 1, 'P2': 0, 'K': 1}
    metrics['sign_times'].clear()
    metrics['sign_cpu_times'].clear()
    metrics['comm_bytes'] = 0

    # start tracemalloc if available
    if _TRACEMALLOC:
        tracemalloc.start()

    metrics['start_wall'] = perf_counter()
    metrics['start_cpu'] = time.process_time()

    # Start a thread for each user (they mostly idle here; orchestrator performs signing)
    threads = []
    for u in users:
        t = threading.Thread(target=user_signing_thread, args=(u,))
        t.daemon = True
        t.start()
        threads.append(t)

    # Run orchestrator (this performs selection and signing sequentially for demo)
    ok = orchestrator_and_sign(users, m, g, q)

    # join threads (they will exit naturally)
    for t in threads:
        t.join(timeout=0.1)

    metrics['end_wall'] = perf_counter()
    metrics['end_cpu'] = time.process_time()

    if _TRACEMALLOC:
        current, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()

    # gather resource usage
    res = report_resource_usage()

    # print summary
    total_wall = metrics['end_wall'] - metrics['start_wall']
    total_cpu = metrics['end_cpu'] - metrics['start_cpu']
    avg_sign = (sum(metrics['sign_times']) / len(metrics['sign_times'])) if metrics['sign_times'] else 0
    avg_sign_cpu = (sum(metrics['sign_cpu_times']) / len(metrics['sign_cpu_times'])) if metrics['sign_cpu_times'] else 0

    print("=== Aggregated Signature Demo (multithreaded selection) ===")
    print(f"Users (N): {N}")
    print(f"Final number of signers recorded (agg_state['n']): {agg_state['n']}")
    print(f"Final verification OK: {ok}")
    print(f"Total wall-clock time: {total_wall:.6f} s")
    print(f"Total CPU time (process_time): {total_cpu:.6f} s")
    print(f"Average per-sign wall time: {avg_sign:.6f} s (over {len(metrics['sign_times'])} signs)")
    print(f"Average per-sign CPU time: {avg_sign_cpu:.6f} s")
    print(f"Aggregate verify time: {metrics['verify_time']:.6f} s")
    print(f"Estimated communication overhead (bytes): {metrics['comm_bytes']}")
    print("Resource usage (best-effort):", res)

# ---------- run the demo ----------
if __name__ == "__main__":
    # for a quick demo use 20 users to run faster; for full scale set 100 (may be slow)
    main_demo(num_users_to_use=N)
