# A05:2025 Injection: CWE-80 Improper Neutralization of Script-Related HTML Tags in a Web Page (Basic XSS)

Reference: [CWE-80](../../../../../references/a05-injection/classifications/cwe-80.md)

## Vulnerable

```php
final class CommentController
{
    public function store(Request $request): View
    {
        $body = (string) $request->input('body', '');
        $cleaned = (string) preg_replace('#<script[^>]*>.*?</script>#is', '', $body);

        return view('comment', ['body' => $cleaned]);
    }
}
```

```blade
<article>{!! $body !!}</article>
```

The controller strips `<script>` blocks with a pattern and the Blade view prints the rest raw, so tags the pattern does not cover, such as `<iframe>` or `<math>`, are parsed as elements and run script.

## Fixed

```php
final class CommentController
{
    public function store(Request $request): View
    {
        $body = (string) $request->input('body', '');

        return view('comment', ['body' => $body]);
    }
}
```

```blade
<article>{{ $body }}</article>
```

## Why it is fixed

Blade `{{ }}` runs `e()` and encodes `<`, `>`, `&`, and quotes for the HTML body context, so the comment is printed as text and no tag it contains becomes an element. The raw `{!! !!}` output and the tag pattern are both gone, so there is no list of tags to walk around. Because the encoding happens at output, the stored comment keeps its original form for search, export, or a future API response.

## Test idea

Post `body=<iframe srcdoc="<script>alert(1)</script>"></iframe>` and assert the fixed view contains `&lt;iframe` and no `<iframe` element, while the vulnerable view returns the live element and the nested script runs.
