// Model 2, byte mode, level L. The largest layout covers a full DNS name and port.
const layouts = [
  { version: 4, blocks: [80], parity: 20, centers: [6, 26] },
  { version: 6, blocks: [68, 68], parity: 18, centers: [6, 34] },
  { version: 9, blocks: [116, 116], parity: 30, centers: [6, 26, 46] },
  { version: 12, blocks: [92, 92, 93, 93], parity: 24, centers: [6, 32, 58] },
];

function multiply(a: number, b: number) {
  let product = 0;
  for (; b; b >>>= 1) {
    if (b & 1) product ^= a;
    a = (a << 1) ^ (a & 128 ? 0x11d : 0);
  }
  return product;
}

function codewords(bytes: Uint8Array, layout: typeof layouts[number]) {
  const bits: number[] = [];
  function append(value: number, length: number) {
    for (let i = length - 1; i >= 0; i--) bits.push((value >> i) & 1);
  }
  append(4, 4);
  append(bytes.length, layout.version < 10 ? 8 : 16);
  for (const byte of bytes) append(byte, 8);
  append(0, 4);

  // Reed–Solomon generator over GF(256), with roots 1, 2, 4, ...
  const generator = [1];
  let root = 1;
  for (let i = 0; i < layout.parity; i++) {
    generator.push(0);
    for (let j = generator.length - 1; j > 0; j--) generator[j] ^= multiply(generator[j - 1], root);
    root = multiply(root, 2);
  }
  const data: number[] = [];
  for (let i = 0; i < bits.length; i += 8) {
    data.push(bits.slice(i, i + 8).reduce((value, bit) => value * 2 + bit));
  }
  const blocks = layout.blocks.map(count => {
    const block = data.splice(0, count);
    for (let i = 0; block.length < count; i++) block.push(i % 2 ? 0x11 : 0xec);
    const remainder = Array<number>(layout.parity).fill(0);
    for (const byte of block) {
      const factor = byte ^ remainder.shift()!;
      remainder.push(0);
      for (let j = 0; j < remainder.length; j++) remainder[j] ^= multiply(generator[j + 1], factor);
    }
    return { block, remainder };
  });
  bits.length = 0;
  for (const part of ["block", "remainder"] as const) {
    for (let i = 0; i < blocks[blocks.length - 1][part].length; i++) {
      for (const block of blocks) if (i < block[part].length) append(block[part][i], 8);
    }
  }
  return bits;
}

const masks = [
  (x: number, y: number) => (x + y) % 2,
  (_: number, y: number) => y % 2,
  (x: number) => x % 3,
  (x: number, y: number) => (x + y) % 3,
  (x: number, y: number) => (Math.floor(y / 2) + Math.floor(x / 3)) % 2,
  (x: number, y: number) => x * y % 2 + x * y % 3,
  (x: number, y: number) => (x * y % 2 + x * y % 3) % 2,
  (x: number, y: number) => ((x + y) % 2 + x * y % 3) % 2,
];

function penalty(grid: number[][]) {
  let score = 0;
  let dark = 0;
  for (const [y, row] of grid.entries()) {
    for (const [x, cell] of row.entries()) {
      dark += cell;
      if (x && y && row[x - 1] === cell && grid[y - 1][x] === cell && grid[y - 1][x - 1] === cell) score += 3;
    }
    for (const line of [row.join(""), grid.map(other => other[y]).join("")]) {
      for (const run of line.match(/0{5,}|1{5,}/g) ?? []) score += run.length - 2;
      score += 40 * (line.match(/(?=00001011101|10111010000)/g)?.length ?? 0);
    }
  }
  return score + 10 * Math.floor(Math.abs(20 * dark / grid.length ** 2 - 10));
}

function encode(bytes: Uint8Array, layout: typeof layouts[number]) {
  const { version, centers } = layout;
  const size = 17 + 4 * version;
  const grid = Array.from({ length: size }, () => Array<number>(size).fill(-1));
  function square(cx: number, cy: number, radius: number) {
    for (let y = Math.max(0, cy - radius); y <= Math.min(cy + radius, size - 1); y++) {
      for (let x = Math.max(0, cx - radius); x <= Math.min(cx + radius, size - 1); x++) {
        const ring = Math.max(Math.abs(x - cx), Math.abs(y - cy));
        grid[y][x] = Number(radius === 4 ? ring !== 2 && ring !== 4 : ring !== 1);
      }
    }
  }
  square(3, 3, 4);
  square(size - 4, 3, 4);
  square(3, size - 4, 4);
  for (const y of centers) for (const x of centers) if (grid[y][x] < 0) square(x, y, 2);
  for (let i = 8; i < size - 8; i++) {
    if (grid[i][6] < 0) grid[i][6] = grid[6][i] = 1 - i % 2;
  }
  if (version >= 7) {
    let check = version;
    for (let i = 0; i < 12; i++) check = (check << 1) ^ (check & 0x800 ? 0x1f25 : 0);
    for (let i = 0; i < 18; i++) {
      const x = size - 11 + i % 3;
      const y = Math.floor(i / 3);
      grid[y][x] = grid[x][y] = ((version << 12 | check) >> i) & 1;
    }
  }

  const bits = codewords(bytes, layout);
  const candidates = masks.map((mask, index) => {
    const cells = grid.map(row => row.slice());
    const format = 8 | index;
    let check = format;
    for (let i = 0; i < 10; i++) check = (check << 1) ^ (check & 0x200 ? 0x537 : 0);
    const info = (format << 10 | check) ^ 0x5412;
    for (let i = 0; i < 15; i++) {
      const bit = (info >> i) & 1;
      if (i < 8) {
        cells[i < 6 ? i : i + 1][8] = cells[8][size - 1 - i] = bit;
        continue;
      }
      cells[8][i === 8 ? 7 : 14 - i] = cells[size - 15 + i][8] = bit;
    }
    cells[size - 8][8] = 1;
    let offset = 0;
    for (let right = size - 1; right > 0; right -= 2) {
      if (right === 6) right--;
      const upward = ((right + 1) & 2) === 0;
      for (let row = 0; row < size; row++) {
        const y = upward ? size - 1 - row : row;
        for (const x of [right, right - 1]) {
          if (cells[y][x] >= 0) continue;
          cells[y][x] = (bits[offset++] ?? 0) ^ Number(mask(x, y) === 0);
        }
      }
    }
    return { cells, score: penalty(cells) };
  });
  return candidates.reduce((best, item) => item.score < best.score ? item : best).cells;
}

export function Qr({ value, label }: { value: string; label: string }) {
  const bytes = new TextEncoder().encode(value);
  const layout = layouts.find(({ version, blocks }) =>
    bytes.length + (version < 10 ? 2 : 3) <= blocks.reduce((sum, count) => sum + count));
  if (!layout) return null;
  const grid = encode(bytes, layout);
  const size = grid.length + 8;
  const path = grid.map((row, y) => row.map((cell, x) => cell ? `M${x + 4} ${y + 4}h1v1h-1z` : "").join("")).join("");
  return <svg role="img" aria-label={label} className="mx-auto w-64 max-w-full" viewBox={`0 0 ${size} ${size}`}
    shapeRendering="crispEdges">
    <rect width={size} height={size} fill="white" />
    <path d={path} fill="black" />
  </svg>;
}
