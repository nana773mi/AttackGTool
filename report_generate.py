import re
import os
import json
import random
import numpy as np
import networkx as nx
from scipy.optimize import linprog
from openai import OpenAI
from backend.app.llm_service import DEEPSEEK_API_KEY


def parse_vulExists(label_string):
    split_string = label_string.split('\'')
    fea = int(split_string[1][3:])/10
    imp = int(split_string[3][3:])/10
    return fea, imp

def parse_attackerCanAccess(label_string):
    split_string = label_string.split('\'')
    fea = int(split_string[1][3:])/10
    return fea

def parse_attackRuleNode(label_string):
    split_string = re.split(r'\: | |\"|\n|\)', label_string)
    fea = int(split_string[-4][3:])/10
    imp = int(split_string[-3][3:])/10
    return fea, imp

def compute_TARA_attackNode(G, keys_prim_nodes):
    fea = 1.0
    imp = 1.0
    for key in keys_prim_nodes:
        if 'fea' in G.nodes[key]:
            fea = fea * G.nodes[key]['fea']
        if 'imp' in G.nodes[key]:
            imp = imp * G.nodes[key]['imp']
    return fea, imp

def update_dot_with_risk_scores(input_dot_path, output_dot_path):
    G = nx.DiGraph(nx.nx_pydot.read_dot(input_dot_path))

    for key in G.nodes:
        if ('shape' in G.nodes[key]) and ('label' in G.nodes[key]):
            if G.nodes[key]['shape'] == 'box':
                if 'vulExists' in G.nodes[key]['label']:
                    fea, imp = parse_vulExists(G.nodes[key]['label'])
                    G.nodes[key]['fea'] = fea
                    G.nodes[key]['imp'] = imp
                elif 'attackerCanAccess' in G.nodes[key]['label']:
                    fea = parse_attackerCanAccess(G.nodes[key]['label'])
                    G.nodes[key]['fea'] = fea
            elif G.nodes[key]['shape'] == 'ellipse':
                fea, imp = parse_attackRuleNode(G.nodes[key]['label'])
                G.nodes[key]['fea'] = fea
                G.nodes[key]['imp'] = imp

    attackNode_keys = [key for key in G.nodes if G.nodes[key].get('shape') == 'ellipse']

    for key in reversed(attackNode_keys):
        keys_prim_nodes = list(G.predecessors(key))
        key_derived_attackNode = list(G.successors(key))
        
        if not key_derived_attackNode:
            continue
            
        fea_pre, imp_pre = compute_TARA_attackNode(G, keys_prim_nodes)
        fea_current = fea_pre * G.nodes[key].get('fea', 1.0)
        imp_current = imp_pre * G.nodes[key].get('imp', 1.0)
        
        key_suc_attackNode = key_derived_attackNode[0]
        G.nodes[key_suc_attackNode]['fea'] = round(fea_current, 3)
        G.nodes[key_suc_attackNode]['imp'] = round(imp_current, 3)
        G.nodes[key_suc_attackNode]['risk'] = round(0.001 + fea_current * imp_current, 3)

    for key in G.nodes:
        if G.out_degree(key) == 0 and 'fea' in G.nodes[key]:
            old_label = G.nodes[key]['label'].replace(':', '-')
            clean_label = old_label.strip('"') 
            new_label = f"\"{clean_label} fea-{G.nodes[key]['fea']} imp-{G.nodes[key]['imp']} risk-{G.nodes[key]['risk']}\""
            G.nodes[key]['label'] = new_label

    nx.drawing.nx_pydot.write_dot(G, output_dot_path)
    with open(output_dot_path, "r", encoding="utf-8") as f:
        return f.read(), G

# 提取路径及可修补的漏洞节点

def extract_attack_paths_and_reqs(G):
    start_nodes = [n for n, d in G.nodes(data=True) if d.get('shape') == 'box' and 'attackerCanAccess' in d.get('label', '')]
    target_nodes = [n for n in G.nodes if G.out_degree(n) == 0]

    if not start_nodes or not target_nodes:
        return None, None, [], {}, [], {}, []

    start_node = start_nodes[0]
    target_node = target_nodes[0]
    
    paths = list(nx.all_simple_paths(G, source=start_node, target=target_node))

    minimax_nodes = set()
    shapley_nodes = set()
    Req_dict_minimax = {} 
    Req_dict_shapley = {} 
    
    for idx, path in enumerate(paths):
        reqs_all = set()
        reqs_vul = set()
        for node in path:
            if node != start_node and node != target_node and G.nodes[node].get('shape') == 'box':
                reqs_all.add(node)
                if 'vulExists' in G.nodes[node].get('label', ''):
                    reqs_vul.add(node)
                    
            for pred in G.predecessors(node):
                if pred != start_node and G.nodes[pred].get('shape') == 'box':
                    reqs_all.add(pred)
                    if 'vulExists' in G.nodes[pred].get('label', ''):
                        reqs_vul.add(pred)
        
        Req_dict_minimax[idx] = reqs_all
        Req_dict_shapley[idx] = reqs_vul
        minimax_nodes.update(reqs_all)
        shapley_nodes.update(reqs_vul)

    return start_node, target_node, paths, Req_dict_minimax, list(minimax_nodes), Req_dict_shapley, list(shapley_nodes)


# 加权 Shapley 值计算

def calculate_shapley_values(G, paths, Req_dict, defendable_nodes, K=500):
    print(f"正在计算加权 Shapley 值 (蒙特卡洛采样 {K} 次)...")
    if not defendable_nodes:
        return {}

    weights = {}
    for node in defendable_nodes:
        fea = G.nodes[node].get('fea', 1.0)
        imp = G.nodes[node].get('imp', 1.0)
        weights[node] = fea * imp

    path_risks = {}
    for idx, path in enumerate(paths):
        target = path[-1]
        path_risks[idx] = G.nodes[target].get('risk', 1.0)

    phi = {node: 0.0 for node in defendable_nodes}

    for _ in range(K):
        shuffled_nodes = list(defendable_nodes)
        random.shuffle(shuffled_nodes)

        S = set()
        v_curr = 0.0
        cum_weight = 0.0

        for j in shuffled_nodes:
            cum_weight += weights[j]
            S.add(j)

            v_new = 0.0
            for idx, reqs in Req_dict.items():
                if reqs and reqs.issubset(S):
                    if path_risks[idx] > v_new:
                        v_new = path_risks[idx]

            marginal = v_new - v_curr
            if marginal > 0:
                phi[j] += (weights[j] / cum_weight) * marginal

            v_curr = v_new

    shapley_results = {}
    for node in defendable_nodes:
        avg_phi = phi[node] / K
        label = G.nodes[node].get('label', str(node)).replace('"', '').replace('\n', ' ')
        clean_label = re.sub(r' fea-[\d\.]+ imp-[\d\.]+ risk-[\d\.]+', '', label).strip()
        shapley_results[clean_label] = round(avg_phi, 4)

    return dict(sorted(shapley_results.items(), key=lambda item: item[1], reverse=True))


# G-CTR Minimax 博弈求解

def calculate_nash_equilibrium(G, paths, Req_dict, defendable_nodes):
    print("正在进行 G-CTR 博弈论纳什均衡计算 (极小极大策略)...")
    num_def = len(defendable_nodes)
    if num_def == 0 or len(paths) == 0:
        return {"status": "skipped", "message": "未找到有效漏洞节点或攻击路径"}

    c = np.zeros(num_def + 1)
    c[-1] = 1.0

    A_ub = []
    b_ub = []

    for idx, path in enumerate(paths):
        target = path[-1]
        path_risk = G.nodes[target].get('risk', 1.0) 
        reqs = Req_dict[idx]
        
        row = np.zeros(num_def + 1)
        row[-1] = -1.0
        
        for i, node in enumerate(defendable_nodes):
            if node in reqs: 
                row[i] = -path_risk
                
        A_ub.append(row)
        b_ub.append(-path_risk)

    A_ub.append([1.0] * num_def + [0.0])
    b_ub.append(1.0)
    bounds = [(0, 1) for _ in range(num_def)] + [(0, None)]

    res = linprog(c, A_ub=A_ub, b_ub=b_ub, bounds=bounds, method='interior-point')

    if res.success:
        optimal_sigmas = res.x[:-1]
        game_value = res.x[-1] 
        
        strategy = {}
        for i, node in enumerate(defendable_nodes):
            if optimal_sigmas[i] > 0.01:
                label = G.nodes[node].get('label', str(node)).replace('"', '').replace('\n', ' ')
                clean_label = re.sub(r' fea-[\d\.]+ imp-[\d\.]+ risk-[\d\.]+', '', label).strip()
                strategy[clean_label] = round(optimal_sigmas[i], 3)
        
        strategy = dict(sorted(strategy.items(), key=lambda item: item[1], reverse=True))
        
        print(f"博弈均衡计算完成，最大残余风险期望值(V): {round(game_value, 4)}")
        return {
            "status": "success",
            "game_value": round(game_value, 4),
            "strategy": strategy
        }
    else:
        return {"status": "failed", "message": "线性规划求解失败"}


# 调用 DeepSeek生成风险评估报告

def generate_tara_report_with_deepseek(dot_content, shapley_data, minimax_data, api_key):
    client = OpenAI(
        api_key=api_key,
        base_url="https://api.deepseek.com"
    )

    shapley_json = json.dumps(shapley_data, ensure_ascii=False, indent=2)
    minimax_json = json.dumps(minimax_data.get('strategy', {}), ensure_ascii=False, indent=2)
    game_value = minimax_data.get('game_value', 'N/A')

    system_prompt = """你是一个资深的汽车网络安全合规专家，精通 ISO 21434 标准与整车电子电气 (E/E) 架构安全设计。
我将提供经过安全分析工具生成的攻击路径 DOT 数据，以及两大核心数学引擎的计算结果：
1. 【加权 Shapley 值危害排名】：反映了各漏洞在全局攻击网络中的固有结构性破坏力（边际贡献）。Shapley 值越高的节点，说明其在越多高危攻击链中扮演了“桥梁”或“致命一击”的角色。
2. 【Minimax 博弈防御分配】：反映了在防御资源受限时，为压低系统全局最大残余风险，通过博弈论算出的最优实战防守兵力分配比例。

请你深度推理这些数据，并直接输出一份面向合规审查与工程研发团队的专业 Markdown 报告（不要输出任何思考过程的占位符）。报告必须包含以下章节：
1. **攻击场景拓扑与攻击路径分析**：明确唯一攻击入口与最终目标，梳理多步攻击路线。
2. **最高风险等级研判**：提取最终目标的残余风险值，专业评估该风险的实际业务和安全影响程度。
3. **博弈论深度分析**（核心章节）：
   - 解释哪些漏洞是系统中的“高危漏洞”（Shapley 值高）。
   - 论述防御资源（Minimax 分配）分配的逻辑。
4. **架构防御与修复建议**：基于交叉分析结果，给出针对性的车规级工程缓解措施。指出哪些应作为“紧急修复”（高 Minimax 权重节点），哪些应纳入“下一代 E/E 架构的长效安全重构”（高 Shapley 权重节点）。"""

    user_prompt = f"""以下是完整的安全数据：

【攻击路径 DOT 数据】
```dot
{dot_content}```
【数据 1：加权 Shapley 漏洞危害值排名】
{shapley_json}

【数据 2：Minimax 博弈论纳什均衡分配结果】

博弈均衡后最大残余风险期望值(V): {game_value}

最优防御资源分配策略:
{minimax_json}

请直接生成综合 TARA 风险评估报告。"""

    print("正在请求 DeepSeek-R1 (推理模型) 进行深度交叉思考并生成报告...")
    response = client.chat.completions.create(
        model="deepseek-reasoner",
        messages=[
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt}
        ]
    )

    reasoning = response.choices[0].message.reasoning_content
    final_report = response.choices[0].message.content

    return reasoning, final_report

if __name__ == "__main__":
    input_file = "AttackGraph.dot"
    output_file = "AttackGraph_with_risk.dot"

    if not os.path.exists(input_file):
        print(f"找不到输入文件: {input_file}")
    else:
        updated_dot_content, G = update_dot_with_risk_scores(input_file, output_file)
        print(f"基础风险指标计算完毕，已保存至 {output_file}")
    
        start_node, target_node, paths, Req_dict_minimax, minimax_nodes, Req_dict_shapley, shapley_nodes = extract_attack_paths_and_reqs(G)
    
    if not minimax_nodes:
        print("未找到有效攻击路径或可防守漏洞节点，程序结束。")
    else:
        shapley_results = calculate_shapley_values(G, paths, Req_dict_shapley, shapley_nodes)
            
        minimax_results = calculate_nash_equilibrium(G, paths, Req_dict_minimax, minimax_nodes)
        
        reasoning, report = generate_tara_report_with_deepseek(updated_dot_content, shapley_results, minimax_results, DEEPSEEK_API_KEY)
        
        
        print("\n" + "=" * 20 + "shapley_results" + "=" * 20 + "\n")
        print(shapley_results)

        print("\n" + "=" * 20 + "minimax_results" + "=" * 20 + "\n")
        print(minimax_results)
        
        with open("TARA_Report.md", "w", encoding="utf-8") as f:
            f.write(report)
        print("\n报告已保存为 TARA_Report.md")
