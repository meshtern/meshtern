import { useId } from "react";

export function AccessPath({ source, target }: { source: string; target: string }) {
  const prefix = useId();
  const paint = (id: string) => `url(#${prefix}${id})`;
  return (
    <div className="scene">
      <svg viewBox="0 0 900 190" preserveAspectRatio="none" aria-hidden="true" className="landscape">
        <defs>
          <linearGradient id={prefix + "mist"} x2="0" y2="1">
            <stop stopColor="#c4ede4" /><stop offset=".97" stopColor="#eefffb" stopOpacity="0" />
          </linearGradient>
          <linearGradient id={prefix + "grass"} x2="0" y2="1">
            <stop stopColor="#b0deb7" /><stop offset="1" stopColor="#e1f5ce" stopOpacity=".2" />
          </linearGradient>
          <pattern id={prefix + "grain"} width="5" height="6" patternUnits="userSpaceOnUse">
            <circle r=".49" cx="1" cy="1" fill="#0a7364" />
            <circle r=".56" cx="3" cy="4" fill="#439581" />
            <circle r=".4" cx="4.5" cy="2" fill="#208163" />
          </pattern>
          <path id={prefix + "mountains"} d="M0 117Q52 66 87 84T204 77T326 89Q376 86 414 57T505 76Q564 94 614 51Q634 36 657 50Q703 7 731 25Q746 34 768 23Q812 -5 842 16L900 52V132H0Z" />
          <path id={prefix + "field"} d="M0 164Q33 101 77 135Q100 117 180 140Q308 118 386 143Q413 135 429 140Q459 103 514 153Q426 149 388 167L0 161M556 161Q648 149 663 131Q710 110 783 140Q838 106 893 146Q805 137 740 160Z" />
        </defs>
        <use href={"#" + prefix + "mountains"} fill={paint("mist")} opacity=".7" />
        <use href={"#" + prefix + "mountains"} fill={paint("grain")} opacity=".15" />
        <use href={"#" + prefix + "field"} fill={paint("grass")} />
        <use href={"#" + prefix + "field"} fill={paint("grain")} opacity=".32" />
        <path d="M637 148Q590 105 631 134Q611 95 641 128Q645 109 653 121L661 143M837 137Q798 86 844 118Q864 64 864 111Q894 99 881 120Q894 120 883 137" fill="#8bc697" />
        <path d="M836 139L859 106M858 139L878 118M650 146L630 129" fill="none" stroke="#479876" strokeWidth="1.5" />
      </svg>
      <img src="/team.png" className="scene-people" alt="" />
      <svg viewBox="0 0 265 90" className="scene-link" aria-hidden="true">
        <path d="M0 60H100M148 60H255" stroke="#008369" strokeWidth="2.4" strokeDasharray="7 5" />
        <path d="M250 52L263 60L250 68Z" fill="#008369" />
        <g stroke="#123e36" strokeWidth="2.7" strokeLinecap="round">
          <path d="M113 51V40C113 25 135 25 135 40V51" fill="none" />
          <rect x="107" y="47" width="34" height="27" rx="4" fill="#ffdc5e" />
          <path d="M111 51H137" stroke="#ffe984" />
          <path d="M124 59v6" strokeWidth="3.6" />
          <circle cx="124" cy="58" r="2" fill="#123e36" />
          <path d="M108 18l-4 -6M124 11l-1 -7M140 17l4 -6" stroke="#866203" />
        </g>
      </svg>
      <svg viewBox="0 0 170 110" className="scene-server" aria-hidden="true">
        <defs>
          <linearGradient id={prefix + "panel"} x2=".75" y2="1">
            <stop stopColor="#f1fff9" /><stop offset="1" stopColor="#a8d6d4" />
          </linearGradient>
          <pattern id={prefix + "vents"} width="3" height="12" patternUnits="userSpaceOnUse">
            <rect width="1.6" height="12" fill="#255958" />
          </pattern>
        </defs>
        <g stroke="#073b39" strokeWidth="2" strokeLinejoin="round">
          <path d="M19 85H33V101Q33 105 29 105H23Q19 105 19 101ZM118 85H133V101Q133 105 129 105H122Q118 105 118 101ZM149 74V96H139V72Z" fill="#488e8a" />
          <path d="M9 28L43 8Q46 6 53 6H151Q162 6 162 17V75Q162 82 156 84L129 97H15Z" fill="#d6efeb" />
          <path d="M130 26L159 10Q162 12 162 17V75Q162 82 156 84L129 97Z" fill="#80b7b7" />
          <path d="M135 58L162 44M135 35L162 20" fill="none" stroke="#427976" strokeWidth="1.2" />
          <path d="M17 24L45 10H149" fill="none" stroke="#fff" />
          {[24, 60].map(y => <g key={y} transform={`translate(5 ${y})`}>
            <rect x="0" y="0" width="128" height="36" rx="7" fill={paint("panel")} />
            <path d="M4 8Q4 4 9 4H119" stroke="white" fill="none" />
            <rect x="14" y="11" width="48" height="13" rx="1" stroke="#94beb8" strokeWidth=".8" fill={paint("vents")} />
            <circle cx="108" cy="17" r="5" fill="#96e517" strokeWidth="1.7" />
            <circle cx="106.5" cy="15" r="1.4" fill="#f9fff3" stroke="none" />
          </g>)}
          <path d="M8 27L47 7H153Q162 7 162 16V80L130 96H10Z" stroke="none" fill={paint("grain")} opacity=".23" />
        </g>
      </svg>
      <strong className="caption from" title={source}>{source}</strong>
      <strong className="caption to" title={target}>{target}</strong>
    </div>
  );
}
