"""Entity Access Graph and Analytics."""
import networkx as nx
from typing import Dict, List, Set, Any, Optional

class AccessGraph:
    def __init__(self) -> None:
        self.G = nx.Graph()
        # Node attributes maps
        self.node_types: Dict[str, str] = {}
        self.node_labels: Dict[str, str] = {}
        self.node_risks: Dict[str, float] = {}

    def add_node(self, node_id: str, node_type: str, label: Optional[str] = None, risk: float = 0.0) -> None:
        if not node_id:
            return
        self.G.add_node(node_id)
        self.node_types[node_id] = node_type
        self.node_labels[node_id] = label or node_id
        # Keep track of the maximum risk seen for this node
        self.node_risks[node_id] = max(self.node_risks.get(node_id, 0.0), risk)

    def add_edge(self, source: str, target: str, edge_type: str) -> None:
        if not source or not target:
            return
        if self.G.has_edge(source, target):
            self.G[source][target]["weight"] = self.G[source][target].get("weight", 0) + 1
        else:
            self.G.add_edge(source, target, type=edge_type, weight=1)

    def observe(self, event: dict, verdict: dict) -> None:
        """Add event nodes and edges to the access graph, updating node risk scores."""
        identity = event.get("identity", {})
        sub = identity.get("sub")
        token_id = identity.get("token_id")
        client_ip = event.get("client_ip")
        route_template = event.get("route_template")
        resource_ids = event.get("resource_ids", [])
        risk_score = verdict.get("risk_score", 0.0)

        # 1. Add nodes with risk
        if sub:
            self.add_node(f"user:{sub}", "user", label=sub, risk=risk_score)
        if token_id:
            # Shorten token labels for cleaner graphs
            token_label = token_id[:8] if len(token_id) > 8 else token_id
            self.add_node(f"token:{token_id}", "token", label=token_label, risk=risk_score)
        if client_ip:
            self.add_node(f"ip:{client_ip}", "ip", label=client_ip, risk=risk_score)
        if route_template:
            self.add_node(f"endpoint:{route_template}", "endpoint", label=route_template, risk=risk_score)
        for r_id in resource_ids:
            if r_id:
                self.add_node(f"resource:{r_id}", "resource", label=r_id, risk=risk_score)

        # 2. Add structural edges
        if sub and client_ip:
            self.add_edge(f"user:{sub}", f"ip:{client_ip}", "user_ip")
        if sub and token_id:
            self.add_edge(f"user:{sub}", f"token:{token_id}", "user_token")
        if token_id and client_ip:
            self.add_edge(f"token:{token_id}", f"ip:{client_ip}", "token_ip")
        if sub and route_template:
            self.add_edge(f"user:{sub}", f"endpoint:{route_template}", "user_endpoint")
        
        for r_id in resource_ids:
            if r_id:
                if sub:
                    self.add_edge(f"user:{sub}", f"resource:{r_id}", "user_resource")
                if route_template:
                    self.add_edge(f"endpoint:{route_template}", f"resource:{r_id}", "endpoint_resource")

    def get_user_resource_degree(self, sub: str) -> int:
        """Count the number of distinct resource nodes accessed by the user."""
        user_node = f"user:{sub}"
        if not self.G.has_node(user_node):
            return 0
        
        # Count resource neighbors
        resource_neighbors = 0
        for neighbor in self.G.neighbors(user_node):
            if neighbor.startswith("resource:"):
                resource_neighbors += 1
        return resource_neighbors

    def get_shared_tokens(self) -> List[Dict[str, Any]]:
        """Identify token hijacking or replay: tokens connected to multiple distinct IPs."""
        anomalies = []
        for node in self.G.nodes:
            if node.startswith("token:"):
                # Find connected IPs
                ips = [n for n in self.G.neighbors(node) if n.startswith("ip:")]
                if len(ips) > 1:
                    anomalies.append({
                        "token_id": node.split(":", 1)[1],
                        "ip_count": len(ips),
                        "ips": [ip.split(":", 1)[1] for ip in ips]
                    })
        return anomalies

    def get_ip_fan_out(self) -> List[Dict[str, Any]]:
        """Identify credential stuffing or proxy abuse: IPs connected to many users."""
        anomalies = []
        for node in self.G.nodes:
            if node.startswith("ip:"):
                users = [n for n in self.G.neighbors(node) if n.startswith("user:")]
                if len(users) > 3:
                    anomalies.append({
                        "ip": node.split(":", 1)[1],
                        "user_count": len(users),
                        "users": [u.split(":", 1)[1] for u in users]
                    })
        return anomalies

    def get_peer_group_anomalies(self, role_users: Dict[str, List[str]], role: str) -> List[Dict[str, Any]]:
        """Compare user resource degree against the peer group median."""
        users = role_users.get(role, [])
        if len(users) < 3:
            return []

        degrees = []
        user_to_degree = {}
        for u in users:
            d = self.get_user_resource_degree(u)
            degrees.append(d)
            user_to_degree[u] = d

        import numpy as np
        median_d = np.median(degrees)
        
        anomalies = []
        for u, d in user_to_degree.items():
            # If user degree is vastly larger than role median
            if d > max(median_d * 4, 3):
                anomalies.append({
                    "sub": u,
                    "role": role,
                    "degree": d,
                    "role_median": float(median_d)
                })
        return anomalies

    def snapshot(self, max_nodes: int = 200) -> Dict[str, List[Dict[str, Any]]]:
        """Export the top nodes and edges by risk score for dashboard representation."""
        if len(self.G.nodes) == 0:
            return {"nodes": [], "links": []}

        # Sort all nodes by risk descending
        sorted_nodes = sorted(
            self.G.nodes,
            key=lambda n: self.node_risks.get(n, 0.0),
            reverse=True
        )
        
        # Take the top nodes
        top_nodes = set(sorted_nodes[:max_nodes])

        # Ensure we always include high risk nodes, and build subgraph
        subgraph = self.G.subgraph(top_nodes)

        # Export nodes
        nodes_list = []
        for node in subgraph.nodes:
            nodes_list.append({
                "id": node,
                "type": self.node_types.get(node, "unknown"),
                "label": self.node_labels.get(node, node),
                "risk": float(self.node_risks.get(node, 0.0))
            })

        # Export edges
        links_list = []
        for u, v, data in subgraph.edges(data=True):
            links_list.append({
                "source": u,
                "target": v,
                "type": data.get("type", "access"),
                "weight": int(data.get("weight", 1))
            })

        return {"nodes": nodes_list, "links": links_list}
