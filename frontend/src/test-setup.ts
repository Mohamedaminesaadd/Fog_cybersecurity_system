// jsdom has no canvas: say so quietly (charts are not drawn in unit tests; their data is tested).
HTMLCanvasElement.prototype.getContext = (() => null) as unknown as typeof HTMLCanvasElement.prototype.getContext;
