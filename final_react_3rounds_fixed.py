import angr
import claripy
import os
import json
from openai import OpenAI

client = OpenAI(api_key=os.environ.get("DEEPSEEK_API_KEY"), base_url="https://api.deepseek.com")

class AngrSolver:
    def __init__(self, binary="./crackme"):
        self.binary = binary
        self.password = None

    def explore(self):
        proj = angr.Project(self.binary, auto_load_libs=False)
        sym_password = claripy.BVS("password", 8*20)
        state = proj.factory.entry_state(stdin=sym_password)
        for i in range(4):
            state.solver.add(sym_password.get_byte(i) != 0)
        state.solver.add(sym_password.get_byte(4) == 0)

        simgr = proj.factory.simulation_manager(state)
        def success(s):
            return b"Success! Flag is found." in s.posix.dumps(1)
        def avoid(s):
            return b"trapped" in s.posix.dumps(1)

        simgr.explore(find=success, avoid=avoid)
        if simgr.found:
            sol = simgr.found[0].solver.eval(sym_password, cast_to=bytes)
            null_idx = sol.find(b'\x00')
            self.password = sol[:null_idx].decode() if null_idx != -1 else sol.decode()
            return f"探索成功，找到密码: {self.password}"
        return "探索失败"

    def get_password(self):
        return f"密码是: {self.password}" if self.password else "尚未求解"

solver = AngrSolver()

tools = [
    {"type": "function", "function": {"name": "explore", "description": "符号执行探索", "parameters": {"type": "object", "properties": {}}}},
    {"type": "function", "function": {"name": "get_password", "description": "获取密码", "parameters": {"type": "object", "properties": {}}}}
]

def call_tool(name, args):
    if name == "explore":
        return solver.explore()
    elif name == "get_password":
        return solver.get_password()
    return "未知工具"

messages = [
    {"role": "system", "content": "你是逆向分析智能体。按顺序：先 explore，再 get_password，最后输出总结。不要提前结束。"},
    {"role": "user", "content": "请分析crackme，找到密码。你需要执行3轮操作。"}
]

# 固定3轮，不提前退出
for step in range(1, 4):
    print(f"\n=== 第 {step} 轮 ===")
    resp = client.chat.completions.create(model="deepseek-chat", messages=messages, tools=tools, tool_choice="auto")
    msg = resp.choices[0].message
    messages.append(msg)

    if msg.content:
        print(f"Thought: {msg.content}")

    if msg.tool_calls:
        for tc in msg.tool_calls:
            tool_name = tc.function.name
            args = json.loads(tc.function.arguments) if tc.function.arguments else {}
            print(f"Action: {tool_name}({args})")
            observation = call_tool(tool_name, args)
            print(f"Observation: {observation}")
            messages.append({"role": "tool", "tool_call_id": tc.id, "content": observation})
    else:
        print("Action: 无工具调用")
        print("Observation: 无")

print("\n✅ 实验完成，最终密码:", solver.get_password())
