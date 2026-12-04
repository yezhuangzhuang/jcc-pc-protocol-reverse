# ADR-0011 · 20008/10012 走 TGCP，静态解密被 DH 会话密钥阻断

日期：2026-12-04
状态：blocked（协议静态逆向）

## 结论

20008/10012 的最终传输层是 TGCP，不是裸 TDR，也不是裸 GCloudSocket。

调用链：

    jkchess
      -> GCloud::LockStepConnector
      -> TGCP API
      -> 20008/10012

GCloud.dll 里确认的函数/字符串：

- GCloud::LockStepConnector::Read
- GCloud::LockStepConnector::onRecvData
- GCloud::LockStepConnector::onRecvUdpData
- tgcpapi_recv
- tgcpapi_update
- tgcpapi_start
- gcloud::tgcpapi_inner::tgcpapi_encrypt_and_send_pkg
- gcloud::tgcpapi_inner::gcloud_tgcpapi_recv_and_decrypt_pkg
- tgcpapi_generate_dh
- gcloud_tgcpapi_send_syn_msg
- gcloud_tgcpapi_set_dh_info

源码路径：

- App\GCloud\Common\Source\gcloud_gcpapi\gcloud_tgcpapi_internal.cpp
- App\GCloud\Common\Source\tgcpapi\tgcpapi_advanced.cpp
- App\GCloud\Common\Source\tgcpapi\tgcpapi.cpp

## 为什么静态解密走不通

TGCP 自己做了：

1. DH 密钥交换（tgcpapi_generate_dh / set_dh_info / send_syn_msg）
2. 会话加密（tgcpapi_encrypt_and_send_pkg）
3. 接收解密（gcloud_tgcpapi_recv_and_decrypt_pkg）
4. 压缩/ACK/认证包

抓包只能拿到：

- 客户端 DHCP/握手消息
- 服务端握手响应
- 加密后的 20008/10012 数据

没有客户端 DH 私钥，就没有会话密钥；payload 不能离线解密。

## 尝试过的替代路径

- ReadProcessMemory：error 5
- NtReadVirtualMemory：0xC0000022
- EnumProcessModules：0
- 动态 hook：反作弊阻止

所以不能从进程里拿 TGCP 会话密钥。

## 影响

- 不能从抓包直接解出 8 人名次/阵容/装备
- 不能自动重复解析新对局
- 协议验收标准无法在当前权限下完成

## 仍然可行的保底

记录页截图/OCR：

- 可以补齐 partial 局的名次/阵容
- 但不是协议解析
- 不能证明协议已解

## 建议

如果要继续协议：

1. 获得授权后做动态调试/注入（当前反作弊阻止）
2. 或者找到 TGCP/DH 私钥可导出的测试模式/日志
3. 否则接受协议路线 blocked，用截图/OCR 做数据兜底

不得把截图数据说成协议结果。
