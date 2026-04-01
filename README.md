# Rest_V1 — 使用者意見回饋頁面

本專案包含一個純前端的**使用者意見回饋表單**（`feedback.html`），可直接在瀏覽器中開啟，無需任何後端伺服器或套件安裝。

## 功能

| 功能 | 說明 |
|------|------|
| 姓名（選填） | 使用者可選擇是否填寫姓名 |
| 電子信箱（必填） | 格式驗證，確保輸入有效信箱 |
| 類別（必填） | 問題回報 / 功能建議 / 一般意見 / 其他 |
| 滿意度評分（必填） | 1–5 分表情符號星級評分 |
| 詳細內容（必填） | 最少 10 字，最多 1000 字，即時字數計算 |
| 送出成功提示 | 表單驗證通過後顯示成功訊息 |

## 使用方式

直接在瀏覽器中開啟 `feedback.html` 即可使用：

```bash
open feedback.html          # macOS
xdg-open feedback.html      # Linux
start feedback.html         # Windows
```

## 整合後端

目前送出表單後，資料會輸出至瀏覽器 console（`console.info('Feedback submitted:', payload)`）。  
若要串接後端 API，請將 `feedback.html` 中的 `setTimeout` 模擬區段替換為 `fetch` 呼叫：

```js
fetch('/api/feedback', {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify(payload),
}).then(/* handle response */);
```
