# 复核记录

2026-12-17，Windows，Python 3.12.13。隔离 PostgreSQL 16，FastAPI 经 Uvicorn 在回环接口提供服务。按同一份 OpenAPI 逐项断言响应及存储结果。

| 检验 | 结果 |
| --- | --- |
| 单元与 HTTP 集成测试 | 9 组通过。包括密钥轮换、并发授权、审计链、撤回与各到期边界。 |
| 直接核对数据库 | 用随机合成值逐表查询，在密文列中核查字节，验证事由没有出现在审计正文。 |
| 5 类合成字段 | 每类 240/240 个标注区间精确匹配，80 条对照中 0 条出现误标。另有四条独立短句做回归。 |
| 依赖 | pip-audit 2.10.1 核对完整固定版本清单中的 18 项，查询时没有返回已知通告。见[原始输出](advisories.json)。 |
| Compose | 配置解析通过。此次在独立 PostgreSQL 和 Python 环境运行，未实测容器构建。 |

首次试跑时，缺失身份的请求在写审计事件时意外返回 503。已调整空身份处理，回归检查要求返回 401，且有拒绝审计。此处的测试仅面向本仓库的合成样件。

## 复跑

以全新 Python 3.12 环境安装 [requirements.txt](../requirements.txt)，使用临时 PostgreSQL 16 并设置 PGHOST、PGPORT、PGDATABASE、PGUSER、PGPASSWORD 与 VAULT_DEMO=1。PGHOST 在宿主机须为 127.0.0.1 或 localhost。用户需能在该专用库创建和移除自己的临时 schema。也可直接执行 README 中的 Compose 检查命令。

```sh
python -m pip check
python -m unittest discover -s tests -v
python -m service.evaluate
```

在另一工具环境安装 pip-audit 2.10.1，使用以下命令。所有运行期包已列入清单，检查时关闭额外解析。这项检查只覆盖指定依赖版本的公开通告，不覆盖基础镜像或业务逻辑。

```sh
python -m pip_audit --no-deps --disable-pip --strict -r requirements.txt --progress-spinner off -f json
```

## 防护检查

按 [OWASP Top 10 2025](https://owasp.org/Top10/2025/) 分类整理本项目的具体控制与后续工作。

| 类别 | 已实现或已测 | 集成时需再确认 |
| --- | --- | --- |
| A01 访问控制 | 站点与城市双重匹配，五种角色、一次性授权、拒绝自批 | 真实组织目录、调岗与离职撤权 |
| A02 配置 | 回环映射，数据服务仅内部网络，独立 schema | 正式环境关闭演示标记并更换凭据、分离数据库角色 |
| A03 供应链 | 固定版本依赖与通告记录 | 哈希锁定、完整镜像清单和许可复核 |
| A04 密码应用 | 字段用 AES-256-GCM，随机 12 字节 nonce，版本和 nonce 设唯一约束，附加数据绑定主体、字段、令牌与站点 | 对接独立 KMS 与密钥恢复演练 |
| A05 输入 | 参数化绑定值，schema 名由服务生成，输入限制长度和枚举 | 核查上游网关与日志 |
| A06 设计 | 同意、一次性审批、按字段到期、撤回删除 | 业务人员复核期限、再授权流程和申请处理时限 |
| A07 身份 | 短期签名票据，固定算法与签发方、受众、过期检查 | 真实会话、吊销与端点限流 |
| A08 完整性 | 审计记录签名串联。对修改每行的副本逐次定位，持有可信链头时检查截尾 | 远端只写归档与独立检查点 |
| A09 审计 | 禁写原值与事由原文，记录拒绝，测试一分钟内第三次查看或导出生成告警事件 | 对接值守通知与审计保留策略 |
| A10 异常 | 错误体固定为 code 与 message，测试缺省授权和重复使用 | 断网、密钥服务故障与恢复演练 |

技术参考包括 [AES-GCM 接口](https://cryptography.io/en/latest/hazmat/primitives/aead/)、[日志建议](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html) 与 [pip-audit 的覆盖范围](https://github.com/pypa/pip-audit)。

已核对运行依赖元数据。[FastAPI](https://github.com/fastapi/fastapi/blob/0.136.3/pyproject.toml) 和数据校验层依赖 [typing_extensions 4.16.0](https://pypi.org/project/typing-extensions/4.16.0/)，标为 PSF-2.0。[cffi 2.1.1](https://pypi.org/project/cffi/2.1.1/) 标为 MIT-0。采用严格许可清单的环境应先确认这两项的准入规则。
