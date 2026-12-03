# 控制台浏览器测试

从仓库根目录运行。测试在真正的 Chromium 中加载 `web/static`，通过 Playwright 拦截页面、API 和 `/hooks/` 请求，不需要启动服务器、连接数据库或配置令牌。

```sh
python -m pip install playwright
python -m playwright install chromium
python -m unittest discover -s test/browser -v
```

如使用已安装的 Chromium 或 Microsoft Edge，可跳过浏览器下载，将 `WARDEN_CHROMIUM` 设为浏览器可执行文件的完整路径。

覆盖匹配请求乱序、按选择顺序接力派发和终止、任务详情的关联与不可信资料、值守规则和一次性令牌、模拟 Alertmanager 信号到晨报、通知已读、安全链接、度量筛选，以及一句话解析后单独确认提交申请。这些用例验证浏览器和 JSON 接口之间的契约，不验证后端鉴权或实际派工。
